// SPDX-License-Identifier: MIT
/*
 * bench.c - "cpu" and "bench": show the dispatch decision and measure every
 *           kernel on every tier this machine can run.
 */
#include "app.h"

#include <arpa/inet.h>

static volatile uint64_t sink_u64;

/* Cycles and ns per call of @fn over @iters iterations. */
#define MEASURE(label, tier, iters, body)				\
	do {								\
		uint64_t c0 = rdtsc_begin(), t0 = now_ns();		\
		for (size_t it = 0; it < (iters); it++) {		\
			body;						\
		}							\
		uint64_t c1 = rdtsc_end(), t1 = now_ns();		\
		printf("  %-14s %-7s %8.2f ns  %8.1f cycles\n", label,	\
		       (tier)->name, (double)(t1 - t0) / (double)(iters),	\
		       (double)(c1 - c0) / (double)(iters));		\
	} while (0)

int cmd_cpu(struct opts *o)
{
	printf("cpu:      %s (%s)\n", g_cpu.brand[0] ? g_cpu.brand : "?", g_cpu.vendor);
	printf("features: sse2=%d sse4.2=%d popcnt=%d bmi1=%d bmi2=%d avx2=%d "
	       "avx512f=%d avx512bw=%d os_avx=%d os_avx512=%d\n",
	       g_cpu.sse2, g_cpu.sse42, g_cpu.popcnt, g_cpu.bmi1, g_cpu.bmi2,
	       g_cpu.avx2, g_cpu.avx512f, g_cpu.avx512bw, g_cpu.os_avx,
	       g_cpu.os_avx512);
	printf("tiers:   ");
	for (int i = 0; i < SIMD_NLEVELS; i++)
		if (arch_tier(i))
			printf(" %s", simd_level_name(i));
	printf("\nselected: %s (crc32c: %s)\n", arch->name,
	       g_cpu.sse42 && arch->level != SIMD_SCALAR ? "crc32 instruction"
							 : "software");
	return 0;
}

/* Reply to @q (a PTR query) with NOERROR + one PTR, or NXDOMAIN. */
static size_t make_reply(uint8_t *r, const uint8_t *q, size_t ql, uint32_t ip,
			 bool hit)
{
	char host[64];
	uint8_t w[WIRE_BUF];
	int wl;

	memcpy(r, q, ql);
	r[2] = 0x81;			/* QR | RD */
	r[3] = hit ? 0x80 : 0x83;	/* RA, NOERROR / NXDOMAIN */
	r[11] = 0;			/* drop the OPT record */
	ql -= 11;
	if (!hit)
		return ql;
	r[7] = 1;
	snprintf(host, sizeof(host), "host-%u-%u-%u-%u.example.net", ip >> 24,
		 (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
	wl = name_to_wire(host, strlen(host), w);
	uint8_t rr[12] = { 0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0x0e, 0x10, 0, (uint8_t)wl };

	memcpy(r + ql, rr, sizeof(rr));
	memcpy(r + ql + sizeof(rr), w, (size_t)wl);
	return ql + sizeof(rr) + (size_t)wl;
}

/*
 * "bench pipeline": the complete per-query user-space path of a PTR sweep
 * in one thread, without sockets: build the query, parse and validate the
 * reply, format the output line, push it through the emitter ring and
 * drain it the way the writer does. This is the code the asm kernels and
 * the compiler flags can make faster; the kernel side (sendmmsg/recvmmsg)
 * is measured by tests/perf.sh.
 */
static int bench_pipeline(struct opts *o)
{
	enum { NP = 16384 };
	uint8_t (*rep)[512] = xaligned_alloc(64, (size_t)NP * 512);
	uint16_t *rlen = xmalloc(NP * sizeof(*rlen));
	struct task *tasks = xaligned_alloc(64, NP * sizeof(*tasks));
	struct writer_cfg wc = { .out_path = "/dev/null" };
	struct writer *w;
	struct emitter em = { 0 };
	struct sink *k;
	struct sockaddr_in sa = { .sin_family = AF_INET };
	char *drain = xmalloc(1 << 20);
	size_t dl = 0, iters = o->end_set ? o->end : (2u << 20);
	uint64_t t0, c0, t1, c1, t_build, t_parse, t_all;

	sa.sin_addr.s_addr = htonl(0x7f000001);
	sa.sin_port = htons(53);
	srv_add(&sa, SRV_RECURSIVE, 0);
	for (uint32_t i = 0; i < NP; i++) {
		struct task *t = &tasks[i];
		uint8_t q[DNS_QUERY_MAX];
		uint32_t ip = 0x0a000000u + i;
		size_t ql;

		memset(t, 0, offsetof(struct task, qname));
		t->unit = UNIT_NONE;
		t->ip = ip;
		t->qtype = DNS_T_PTR;
		t->nsub = 1;
		t->qlen = (uint8_t)ip4_ptr_wire(ip, t->qname);
		ql = dns_build_query(q, (uint16_t)i, t->qname, t->qlen, DNS_T_PTR,
				     true, true);
		rlen[i] = (uint16_t)make_reply(rep[i], q, ql, ip, ip % 3 == 0);
	}
	w = writer_open(&wc);
	if (!w)
		return 1;
	bring_init(&em.ring, 1u << 21);
	em.w = w;
	em.scratch = xmalloc(sizeof(struct emit_buf));
	k = sink_ptr_new(o, w);

	/* stage 1: query construction */
	t0 = now_ns();
	for (size_t it = 0; it < iters; it++) {
		const struct task *t = &tasks[it & (NP - 1)];
		uint8_t q[DNS_QUERY_MAX];

		sink_u64 += dns_build_query(q, (uint16_t)it, t->qname, t->qlen,
					    t->qtype, true, true);
	}
	t_build = now_ns() - t0;
	/* stage 2: parse + question check */
	t0 = now_ns();
	for (size_t it = 0; it < iters; it++) {
		const struct task *t = &tasks[it & (NP - 1)];
		struct dns_msg m;

		if (dns_parse(&m, rep[it & (NP - 1)], rlen[it & (NP - 1)]) ||
		    !dns_question_matches(&m, t->qname, t->qlen, t->qtype))
			die("bench: reply %zu does not validate", it);
		sink_u64 += m.nan;
	}
	t_parse = now_ns() - t0;
	/* everything: build, parse, check, format, emit, drain */
	t0 = now_ns();
	c0 = rdtsc_begin();
	for (size_t it = 0; it < iters; it++) {
		const struct task *t = &tasks[it & (NP - 1)];
		uint8_t q[DNS_QUERY_MAX];
		struct dns_msg m;
		const struct brec *h;

		sink_u64 += dns_build_query(q, (uint16_t)it, t->qname, t->qlen,
					    t->qtype, true, true);
		if (dns_parse(&m, rep[it & (NP - 1)], rlen[it & (NP - 1)]) ||
		    !dns_question_matches(&m, t->qname, t->qlen, t->qtype))
			die("bench: reply %zu does not validate", it);
		k->result(k, &em, t, &m, 0, 1000);
		while ((h = bring_peek(&em.ring))) {
			if (dl + h->len > (1u << 20))
				dl = 0;
			memcpy(drain + dl, h + 1, h->len);
			dl += h->len;
			bring_release(&em.ring);
		}
	}
	c1 = rdtsc_end();
	t1 = now_ns();
	t_all = t1 - t0;
	printf("pipeline (%s, %s output, %zu queries, 1/3 with a PTR):\n",
	       arch->name, o->json ? "json" : "text", iters);
	printf("  build query        %7.1f ns/q\n", (double)t_build / (double)iters);
	printf("  parse + validate   %7.1f ns/q\n", (double)t_parse / (double)iters);
	printf("  full path          %7.1f ns/q  %7.1f cycles/q  = %.2f M q/s per core\n",
	       (double)t_all / (double)iters, (double)(c1 - c0) / (double)iters,
	       (double)iters / ((double)t_all / 1e9) / 1e6);
	sink_free(k);
	writer_close(w, true);
	bring_free(&em.ring);
	free(em.scratch);
	free(drain);
	free(rep);
	free(rlen);
	free(tasks);
	return 0;
}

int cmd_bench(struct opts *o)
{
	if (o->ninputs && !strcmp(o->inputs[0], "pipeline"))
		return bench_pipeline(o);
	enum { NNAMES = 4096 };
	static char names[NNAMES][128];
	static size_t lens[NNAMES];
	static uint8_t wa[NNAMES][WIRE_BUF], wb[NNAMES][WIRE_BUF];
	static const char *const words[] = {
		"www", "mail", "cloud-scanner", "api", "cdn", "eu-west-1",
		"compute", "internet-research-project", "net", "com", "org",
		"linodeusercontent", "in-addr", "arpa", "ns1", "static",
	};
	struct rng r;
	size_t iters = 4u << 20;
	uint8_t tmp[WIRE_BUF];

	rng_seed(&r, 42);
	for (int i = 0; i < NNAMES; i++) {
		size_t n = 0;
		int labels = 2 + (int)(rng_next(&r) % 5);

		for (int l = 0; l < labels; l++) {
			const char *w = words[rng_next(&r) % ARRAY_SIZE(words)];

			n += (size_t)snprintf(names[i] + n, sizeof(names[i]) - n, "%s%s",
					      l ? "." : "", w);
		}
		lens[i] = n;
		name_to_wire_ops(arch_tier(SIMD_SCALAR), names[i], n, wa[i]);
		memcpy(wb[i], wa[i], WIRE_BUF);
		for (size_t k = 0; k < n; k++)
			if (rng_next(&r) & 1 && wb[i][k] >= 'a' && wb[i][k] <= 'z')
				wb[i][k] ^= 0x20;
	}
	cmd_cpu(o);
	printf("\n%zu iterations per row, names of 7..80 characters\n", iters);
	for (int lv = 0; lv < SIMD_NLEVELS; lv++) {
		const struct arch_ops *t = arch_tier(lv);

		if (!t)
			continue;
		printf("%s\n", t->name);
		MEASURE("name_to_wire", t, iters, {
			size_t k = it & (NNAMES - 1);
			sink_u64 += (uint64_t)name_to_wire_ops(t, names[k], lens[k], tmp);
		});
		MEASURE("eq_ci", t, iters, {
			size_t k = it & (NNAMES - 1);
			sink_u64 += t->eq_ci(wa[k], wb[k], lens[k] + 2);
		});
		MEASURE("hex8", t, iters, sink_u64 += t->hex8((uint32_t)it, false));
		MEASURE("crc32c(64B)", t, iters, {
			size_t k = it & (NNAMES - 1);
			sink_u64 += t->crc32c(0, wa[k], 64);
		});
	}
	return 0;
}
