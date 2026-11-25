/*
 * unit.c - unit tests: SIMD tiers against the scalar reference, DNS parser
 * fuzzing, CIDR algebra against a bitmap, permutation bijectivity, SPSC
 * rings and the eventcount under two threads, pattern formatting, the
 * checkpoint round trip.
 */
#include "app.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>

static int fails, checks;

#define CHECK(cond, ...) do {						\
	checks++;							\
	if (!(cond)) {							\
		if (fails++ < 64) {					\
			fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);	\
			fprintf(stderr, __VA_ARGS__);			\
			fputc('\n', stderr);				\
		}							\
	}								\
} while (0)

static struct rng R;

static uint64_t rnd(void)
{
	return rng_next(&R);
}

/* ---------------------------------------------------------------------- */

static void t_arch(void)
{
	const struct arch_ops *ref = arch_tier(SIMD_SCALAR);
	static const char alpha[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.";
	static const char odd[] = " \t\x01\x7f\x80\xff..";

	for (int it = 0; it < 300000; it++) {
		char txt[300];
		size_t len = rnd() % 280;
		uint8_t o0[WIRE_BUF], o1[WIRE_BUF], a[WIRE_BUF], b[WIRE_BUF];
		size_t n = rnd() % 256;
		uint32_t v = (uint32_t)rnd();

		for (size_t i = 0; i < len; i++) {
			uint64_t x = rnd();

			txt[i] = x % 50 ? alpha[x % (sizeof(alpha) - 1)]
					: odd[x % (sizeof(odd) - 1)];
		}
		for (size_t i = 0; i < WIRE_BUF; i++) {
			a[i] = (uint8_t)rnd();
			b[i] = (uint8_t)rnd();
		}
		memcpy(b, a, n);
		for (size_t i = 0; i < n; i++) {
			uint64_t x = rnd() % 16;

			if (x == 0 && ((a[i] | 0x20) >= 'a' && (a[i] | 0x20) <= 'z'))
				b[i] ^= 0x20;
			else if (x == 1 && rnd() % 64 == 0)
				b[i] ^= (uint8_t)(1 + rnd() % 255);
		}
		int r0 = name_to_wire_ops(ref, txt, len, o0);
		bool e0 = ref->eq_ci(a, b, n);
		uint64_t h0 = ref->hex8(v, it & 1);
		uint32_t c0 = ref->crc32c(0, txt, len);

		for (int lv = SIMD_SSE2; lv < SIMD_NLEVELS; lv++) {
			const struct arch_ops *t = arch_tier(lv);

			if (!t)
				continue;
			memset(o1, 0xa5, sizeof(o1));
			int r1 = name_to_wire_ops(t, txt, len, o1);

			CHECK(r1 == r0 && (r0 < 0 || !memcmp(o0, o1, (size_t)r0)),
			      "name_to_wire %s len %zu: %d vs %d", t->name, len, r1, r0);
			CHECK(t->eq_ci(a, b, n) == e0, "eq_ci %s n %zu", t->name, n);
			CHECK(t->hex8(v, it & 1) == h0, "hex8 %s %08x", t->name, v);
			CHECK(t->crc32c(0, txt, len) == c0, "crc32c %s", t->name);
		}
	}
	CHECK(arch->crc32c(0, "123456789", 9) == 0xe3069283u, "crc32c vector");
	CHECK(ref->crc32c(0, "123456789", 9) == 0xe3069283u, "crc32c sw vector");
	{
		uint8_t w[WIRE_BUF];

		CHECK(name_to_wire("a.b.", 4, w) == 5 && !memcmp(w, "\1a\1b\0", 5), "a.b.");
		CHECK(name_to_wire(".", 1, w) == 1 && w[0] == 0, "root");
		CHECK(name_to_wire("a..b", 4, w) < 0, "empty label");
		CHECK(name_to_wire(".a", 2, w) < 0, "leading dot");
		char l64[70];

		memset(l64, 'x', 64);
		CHECK(name_to_wire(l64, 64, w) < 0, "64-byte label");
		CHECK(name_to_wire(l64, 63, w) == 65, "63-byte label");
		char big[260];

		for (int i = 0; i < 254; i++)
			big[i] = i % 2 ? '.' : 'q';
		CHECK(name_to_wire(big, 253, w) == 255, "253 chars");
		CHECK(name_to_wire(big, 254, w) == 255, "253 chars + dot");
		big[254] = 'q';
		CHECK(name_to_wire(big, 255, w) < 0, "255 chars");
		uint64_t h = arch->hex8(0xdeadbeef, false);

		CHECK(!memcmp(&h, "deadbeef", 8), "hex8 text");
		h = arch->hex8(0x0a0b0c0d, true);
		CHECK(!memcmp(&h, "0A0B0C0D", 8), "hex8 upper");
	}
}

/* ---------------------------------------------------------------------- */

static void t_dns(void)
{
	uint8_t q[DNS_QUERY_MAX], w[WIRE_BUF], buf[DNS_RX_MAX + WIRE_BUF];
	struct dns_msg m;
	char txt[2048];
	int wl = name_to_wire("Www.Example.COM", 15, w);
	size_t ql = dns_build_query(q, 0x1234, w, (size_t)wl, DNS_T_A, true, true);

	CHECK(ql == 12 + (size_t)wl + 4 + 11, "query length %zu", ql);
	CHECK(q[2] == 0x01 && q[11] == 1, "RD and ARCOUNT");
	/* a reply: question + compressed CNAME + A */
	memcpy(buf, q, 12 + (size_t)wl + 4);
	size_t n = 12 + (size_t)wl + 4;

	buf[2] = 0x81;
	buf[3] = 0x80;
	buf[7] = 2;
	buf[11] = 0;
	{
		static const uint8_t rr1[] = { 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6,
					       3, 'c', 'd', 'n', 0xc0, 0x10 };
		static const uint8_t rr2[] = { 0xc0, 0x1d + 4 + 0, 0, 1, 0, 1, 0, 0, 0, 60,
					       0, 4, 192, 0, 2, 7 };

		memcpy(buf + n, rr1, sizeof(rr1));
		size_t cname_at = n + 12;

		n += sizeof(rr1);
		memcpy(buf + n, rr2, sizeof(rr2));
		buf[n + 1] = (uint8_t)cname_at;
		n += sizeof(rr2);
	}
	CHECK(dns_parse(&m, buf, n) == 0 && m.nan == 2, "parse reply");
	CHECK(dns_question_matches(&m, w, (size_t)wl, DNS_T_A), "question match");
	w[1] ^= 0x20;
	CHECK(dns_question_matches(&m, w, (size_t)wl, DNS_T_A), "case-insensitive");
	w[2] ^= 1;
	CHECK(!dns_question_matches(&m, w, (size_t)wl, DNS_T_A), "mismatch detected");
	CHECK(dns_rdata_text(&m, &m.rr[0], txt, sizeof(txt)) > 0 &&
	      !strcmp(txt, "cdn.Example.COM"), "cname text '%s'", txt);
	CHECK(dns_rdata_text(&m, &m.rr[1], txt, sizeof(txt)) > 0 &&
	      !strcmp(txt, "192.0.2.7"), "a text '%s'", txt);

	/* compression loops and forward pointers must fail */
	{
		uint8_t p[64] = { 0 };
		uint8_t out[WIRE_BUF];

		p[12] = 0xc0;
		p[13] = 12;			/* points at itself */
		CHECK(dns_name_expand(p, 14, 12, out) < 0, "self pointer");
		p[12] = 0xc0;
		p[13] = 20;			/* forward */
		p[20] = 0;
		CHECK(dns_name_expand(p, 30, 12, out) < 0, "forward pointer");
		p[12] = 1; p[13] = 'a'; p[14] = 0xc0; p[15] = 12;	/* a -> itself */
		CHECK(dns_name_expand(p, 16, 12, out) < 0, "label loop");
	}
	/* escaping */
	{
		static const uint8_t ev[] = { 5, 'a', '.', 'b', ' ', '\n', 2, '\\', '"', 0 };

		CHECK(dns_wire_to_text(ev, txt, sizeof(txt)) > 0 &&
		      !strcmp(txt, "a\\.b\\032\\010.\\\\\\\""), "escape '%s'", txt);
	}
	/* fuzz: random and mutated packets never crash and never overrun */
	for (int it = 0; it < 200000; it++) {
		size_t len = it % 2 ? n : rnd() % 600;

		if (it % 2) {
			memcpy(buf, q, 0);
			/* mutate the valid reply */
			uint8_t tmp[600];

			memcpy(tmp, buf, n);
			for (int k = 0; k < 1 + (int)(rnd() % 6); k++)
				tmp[rnd() % n] = (uint8_t)rnd();
			memcpy(buf + 1000, tmp, n);
			if (dns_parse(&m, buf + 1000, n) == 0)
				for (unsigned i = 0; i < m.nrr; i++)
					dns_rdata_text(&m, &m.rr[i], txt, sizeof(txt));
		} else {
			for (size_t i = 0; i < len; i++)
				buf[2000 + i] = (uint8_t)rnd();
			buf[2004] = 0;
			buf[2005] = (uint8_t)(rnd() % 2);
			if (dns_parse(&m, buf + 2000, len) == 0)
				for (unsigned i = 0; i < m.nrr; i++) {
					dns_rdata_text(&m, &m.rr[i], txt, sizeof(txt));
					dns_name_expand(m.buf, m.len, m.rr[i].name_off, w);
				}
		}
	}
	/* re-create the reply buffer (the fuzz loop overwrote nothing below n) */
	CHECK(1, "fuzz survived");

	/* IPv4 helpers */
	{
		uint32_t ip;
		char t[16], ref[64];
		uint8_t pw[64], rw[WIRE_BUF];

		CHECK(!ip4_parse("192.0.2.1", 9, &ip) && ip == 0xc0000201, "ip4 parse");
		CHECK(ip4_parse("192.0.2.01", 10, &ip) < 0, "leading zero");
		CHECK(ip4_parse("256.0.0.1", 9, &ip) < 0, "octet > 255");
		CHECK(ip4_parse("1.2.3", 5, &ip) < 0, "three parts");
		CHECK(ip4_parse("1.2.3.4.", 8, &ip) < 0, "trailing dot");
		for (int it = 0; it < 100000; it++) {
			uint32_t v = (uint32_t)rnd();

			ip4_text(v, t);
			snprintf(ref, sizeof(ref), "%u.%u.%u.%u", v >> 24, (v >> 16) & 255,
				 (v >> 8) & 255, v & 255);
			CHECK(!strcmp(t, ref), "ip4_text %s vs %s", t, ref);
			int pl = ip4_ptr_wire(v, pw);

			snprintf(ref, sizeof(ref), "%u.%u.%u.%u.in-addr.arpa", v & 255,
				 (v >> 8) & 255, (v >> 16) & 255, v >> 24);
			int rl = name_to_wire(ref, strlen(ref), rw);

			CHECK(pl == rl && !memcmp(pw, rw, (size_t)pl), "ptr wire %s", ref);
		}
	}
}

/* ---------------------------------------------------------------------- */

static void t_cidr(void)
{
	struct range r;

	CHECK(!cidr_parse("10.0.0.7/24", 11, &r) && r.lo == 0x0a000000 &&
	      r.hi == 0x0a0000ff, "prefix with host bits");
	CHECK(!cidr_parse("0.0.0.0/0", 9, &r) && r.lo == 0 && r.hi == 0xffffffff, "/0");
	CHECK(!cidr_parse("1.2.3.4-1.2.3.9", 15, &r) && r.hi - r.lo == 5, "range");
	CHECK(cidr_parse("1.2.3.9-1.2.3.4", 15, &r) < 0, "reversed range");
	CHECK(cidr_parse("1.2.3.4/33", 10, &r) < 0, "/33");

	/* set algebra against a bitmap over 10.0.0.0/20 */
	for (int it = 0; it < 300; it++) {
		static uint8_t want[4096];
		struct cidr_set s, ex;

		cidr_init(&s);
		cidr_init(&ex);
		memset(want, 0, sizeof(want));
		for (int k = 0; k < 1 + (int)(rnd() % 20); k++) {
			uint32_t a = (uint32_t)(rnd() % 4096), b = a + (uint32_t)(rnd() % 300);

			b = MIN(b, 4095u);
			cidr_add(&s, 0x0a000000 + a, 0x0a000000 + b);
			for (uint32_t x = a; x <= b; x++)
				want[x] |= 1;
		}
		for (int k = 0; k < (int)(rnd() % 6); k++) {
			uint32_t a = (uint32_t)(rnd() % 4096), b = a + (uint32_t)(rnd() % 200);

			b = MIN(b, 4095u);
			cidr_add(&ex, 0x0a000000 + a, 0x0a000000 + b);
			for (uint32_t x = a; x <= b; x++)
				want[x] |= 2;
		}
		cidr_normalize(&s);
		cidr_normalize(&ex);
		cidr_subtract(&s, &ex);
		cidr_index_build(&s);
		uint64_t cnt = 0;

		for (int x = 0; x < 4096; x++)
			cnt += want[x] == 1;
		CHECK(s.total == cnt, "total %llu want %llu", (unsigned long long)s.total,
		      (unsigned long long)cnt);
		for (uint64_t i = 0; i < s.total; i++) {
			uint32_t ip = cidr_at(&s, i) - 0x0a000000;

			CHECK(ip < 4096 && want[ip] == 1, "cidr_at %u", ip);
		}
		cidr_free(&s);
		cidr_free(&ex);
	}
	/* permutation is a bijection */
	for (int it = 0; it < 400; it++) {
		uint64_t n = it < 300 ? 1 + rnd() % 3000 : 1 + rnd() % 300000;
		struct perm p;
		uint8_t *seen = calloc(n, 1);
		bool ok = true;

		perm_init(&p, n, rnd(), true);
		for (uint64_t i = 0; i < n; i++) {
			uint64_t v = perm_at(&p, i);

			if (v >= n || seen[v]++)
				ok = false;
		}
		CHECK(ok, "perm n=%llu not a bijection", (unsigned long long)n);
		free(seen);
	}
}

/* aggregation callback: check coverage */
struct aggchk {
	uint64_t next;
	bool ok;
};

static void agg_cb(uint32_t base, int plen, void *ctx)
{
	struct aggchk *a = ctx;
	uint64_t size = 1ULL << (32 - plen);

	if (base != a->next || (base & (size - 1)))
		a->ok = false;
	a->next = (uint64_t)base + size;
}

static void t_aggregate(void)
{
	for (int it = 0; it < 20000; it++) {
		uint32_t lo = (uint32_t)rnd(), hi;
		struct aggchk a;

		hi = lo + (uint32_t)(rnd() % (it % 2 ? 100000 : 300));
		if (hi < lo)
			hi = 0xffffffff;
		a.next = lo;
		a.ok = true;
		cidr_aggregate_range(lo, hi, agg_cb, &a);
		CHECK(a.ok && a.next == (uint64_t)hi + 1, "aggregate %08x-%08x", lo, hi);
	}
}

/* ---------------------------------------------------------------------- */

#define NITEMS 3000000ULL

static struct spsc ring;
static struct eventcount ec_data, ec_space;
static struct bring bring_;

static void *prod_fn(void *arg)
{
	uint64_t i = 0;

	while (i < NITEMS) {
		size_t n;
		uint64_t *p = spsc_reserve(&ring, 64, &n);

		if (!n) {
			uint32_t key = ec_prepare(&ec_space);

			if (spsc_count(&ring) <= ring.mask) {
				ec_cancel(&ec_space);
				continue;
			}
			ec_wait(&ec_space, key, 50);
			continue;
		}
		size_t k = 0;

		while (k < n && i < NITEMS)
			p[k++] = i++;
		spsc_commit(&ring, k);
		ec_notify(&ec_data);
	}
	return NULL;
}

static void t_spsc(void)
{
	pthread_t th;
	uint64_t expect = 0;

	spsc_init(&ring, 1024, sizeof(uint64_t));
	ec_init(&ec_data);
	ec_init(&ec_space);
	pthread_create(&th, NULL, prod_fn, NULL);
	while (expect < NITEMS) {
		size_t n;
		uint64_t *p = spsc_peek(&ring, 128, &n);

		if (!n) {
			uint32_t key = ec_prepare(&ec_data);

			if (spsc_count(&ring)) {
				ec_cancel(&ec_data);
				continue;
			}
			ec_wait(&ec_data, key, 50);
			continue;
		}
		for (size_t k = 0; k < n; k++) {
			if (p[k] != expect) {
				CHECK(0, "spsc order: got %llu want %llu",
				      (unsigned long long)p[k], (unsigned long long)expect);
				expect = p[k];
			}
			expect++;
		}
		spsc_release(&ring, n);
		ec_notify(&ec_space);
	}
	pthread_join(th, NULL);
	CHECK(expect == NITEMS, "spsc count");
	spsc_free(&ring);
}

#define NRECS 1000000

static void *bprod_fn(void *arg)
{
	struct rng r;

	rng_seed(&r, 7);
	for (uint32_t i = 0; i < NRECS; i++) {
		uint32_t len = 4 + (uint32_t)(rng_next(&r) % 900);
		uint8_t *p;

		while (!(p = bring_reserve(&bring_, len, 1))) {
			uint32_t key = ec_prepare(&ec_space);

			p = bring_reserve(&bring_, len, 1);
			if (p) {
				ec_cancel(&ec_space);
				break;
			}
			ec_wait(&ec_space, key, 50);
		}
		memcpy(p, &i, 4);
		memset(p + 4, (int)(i & 0xff), len - 4);
		bring_commit(&bring_);
		ec_notify(&ec_data);
	}
	return NULL;
}

static void t_bring(void)
{
	pthread_t th;
	struct rng r;
	uint32_t expect = 0;
	bool ok = true;

	bring_init(&bring_, 64 << 10);
	ec_init(&ec_data);
	ec_init(&ec_space);
	rng_seed(&r, 7);
	pthread_create(&th, NULL, bprod_fn, NULL);
	while (expect < NRECS) {
		const struct brec *h = bring_peek(&bring_);

		if (!h) {
			uint32_t key = ec_prepare(&ec_data);

			if (!bring_empty(&bring_)) {
				ec_cancel(&ec_data);
				continue;
			}
			ec_wait(&ec_data, key, 50);
			continue;
		}
		uint32_t want = 4 + (uint32_t)(rng_next(&r) % 900), id;
		const uint8_t *p = (const uint8_t *)(h + 1);

		memcpy(&id, p, 4);
		if (h->len != want || id != expect ||
		    (want > 4 && p[want - 1] != (expect & 0xff))) {
			if (ok)
				fprintf(stderr, "bring: rec %u: len %u want %u id %u kind %u "
					"tail %llu head %llu\n", expect, h->len, want, id,
					h->kind, (unsigned long long)bring_.tail,
					(unsigned long long)bring_.head);
			ok = false;
		}
		expect++;
		bring_release(&bring_);
		ec_notify(&ec_space);
	}
	pthread_join(th, NULL);
	CHECK(ok, "bring records corrupted or out of order");
	bring_free(&bring_);
}

/* ---------------------------------------------------------------------- */

static void t_pattern_ckpt(void)
{
	uint16_t ty = DNS_T_A;
	struct task *t = xaligned_alloc(16, sizeof(*t));
	char txt[300], ref[300];

	for (int which = 0; which < 3; which++) {
		static const char *const fmts[] = { "s-%08x.example.net", "n%dx.test",
						    "z%06X.q" };
		uint64_t start = which == 0 ? 0xfffffff0ULL : 99990;
		struct source *s = src_pattern(fmts[which], start, start + 40, &ty, 1, 0);

		for (uint64_t v = start; v < start + 40; v++) {
			CHECK(s->next(s, t) == 1, "pattern next");
			dns_wire_to_text(t->qname, txt, sizeof(txt));
			if (which == 0)
				snprintf(ref, sizeof(ref), "s-%08llx.example.net", (unsigned long long)v);
			else if (which == 1)
				snprintf(ref, sizeof(ref), "n%llux.test", (unsigned long long)v);
			else
				snprintf(ref, sizeof(ref), "z%06llX.q", (unsigned long long)v);
			CHECK(!strcmp(txt, ref), "pattern '%s' vs '%s'", txt, ref);
			CHECK(t->unit == v - start, "pattern unit");
		}
		CHECK(s->next(s, t) == 0, "pattern end");
		s->destroy(s);
	}
	/* found by tests/fuzz.c (UBSan): widths that overflow int */
	{
		static const char *const wide[] = { "a%2147483648x.test", "a%4294967297x.test",
						    "a%99999999999999999999x.test", "a%021x.t" };
		char err[128];

		for (size_t i = 0; i < ARRAY_SIZE(wide); i++)
			CHECK(pattern_check(wide[i], err, sizeof(err)) < 0, "width '%s' accepted",
			      wide[i]);
		CHECK(!pattern_check("a%020x.t", err, sizeof(err)), "width 20 refused");
	}
	{
		char path[] = "/tmp/dnsfast-unit-XXXXXX";
		int fd = mkstemp(path);
		struct ckpt a = { 0x0123456789abcdefULL, 3, 987654321, 42 }, b;

		close(fd);
		CHECK(!ckpt_write(path, &a) && !ckpt_read(path, &b) &&
		      b.cfg_hash == a.cfg_hash && b.pass == 3 && b.unit == a.unit &&
		      b.seed == 42, "checkpoint round trip");
		/* found by tests/fuzz.c: fscanf() took these as valid */
		{
			static const char *const bad[] = {
				"dnsfast-checkpoint 1\nhash 00000000000000ab\npass 1\nunit -1\nseed 4\n",
				"dnsfast-checkpoint 1\nhash 00000000000000ab\npass 1\nunit 3\n"
				"seed 99999999999999999999999\n",
				"dnsfast-checkpoint 1\nhash 00000000000000ab\npass 4294967296\nunit 3\nseed 4\n",
				"dnsfast-checkpoint 1\nhash 00000000000000ab\npass +1\nunit 3\nseed 4\n",
				"dnsfast-checkpoint 1\nhash 00000000000000ab\npass 1\nunit 3x\nseed 4\n",
				"dnsfast-checkpoint 1\nhash 10000000000000000\npass 1\nunit 3\nseed 4\n",
			};

			for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
				FILE *f = fopen(path, "w");

				fputs(bad[i], f);
				fclose(f);
				CHECK(ckpt_read(path, &b) == -EINVAL, "corrupt checkpoint %zu accepted", i);
			}
		}
		unlink(path);
		CHECK(ckpt_read(path, &b) == -ENOENT, "missing checkpoint");
	}
	free(t);
}

/* ---------------------------------------------------------------------- */
/* RFC conformance of the reply parser: one rule per check                */
/* ---------------------------------------------------------------------- */

/* A tiny reply builder: names are presentation text, NULL = pointer to 12. */
struct pk {
	uint8_t b[DNS_TCP_MAX + WIRE_BUF];
	size_t n;
};

static void pk_u8(struct pk *p, unsigned v) { p->b[p->n++] = (uint8_t)v; }
static void pk_u16(struct pk *p, unsigned v) { pk_u8(p, v >> 8); pk_u8(p, v); }
static void pk_u32(struct pk *p, uint32_t v) { pk_u16(p, v >> 16); pk_u16(p, v & 0xffff); }
static void pk_raw(struct pk *p, const void *d, size_t n)
{
	if (n)
		memcpy(p->b + p->n, d, n);
	p->n += n;
}

static void pk_name(struct pk *p, const char *name)
{
	uint8_t w[WIRE_BUF];

	if (!name) {
		pk_u16(p, 0xc00c);
		return;
	}
	pk_raw(p, w, (size_t)name_to_wire(name, strlen(name), w));
}

static void pk_set16(struct pk *p, size_t at, unsigned v)
{
	p->b[at] = (uint8_t)(v >> 8);
	p->b[at + 1] = (uint8_t)v;
}

/* header + question; flags = QR|RD|RA by default */
static void pk_start(struct pk *p, const char *qname, uint16_t qtype, unsigned rcode)
{
	p->n = 0;
	pk_u16(p, 0x4242);
	pk_u16(p, 0x8180 | rcode);
	pk_u16(p, 1);
	pk_u16(p, 0);
	pk_u16(p, 0);
	pk_u16(p, 0);
	pk_name(p, qname);
	pk_u16(p, qtype);
	pk_u16(p, 1);
}

static void pk_count(struct pk *p, int sec)	/* 0 AN, 1 NS, 2 AR */
{
	size_t at = 6 + 2 * (size_t)sec;

	pk_set16(p, at, (unsigned)((p->b[at] << 8 | p->b[at + 1]) + 1));
}

/* one record; rdlen = -1: use n */
static void pk_rr(struct pk *p, int sec, const char *owner, uint16_t type,
		  uint16_t cls, uint32_t ttl, const void *rd, size_t n)
{
	pk_name(p, owner);
	pk_u16(p, type);
	pk_u16(p, cls);
	pk_u32(p, ttl);
	pk_u16(p, (unsigned)n);
	pk_raw(p, rd, n);
	pk_count(p, sec);
}

static void pk_a(struct pk *p, const char *owner, uint8_t last)
{
	uint8_t ip[4] = { 192, 0, 2, last };

	pk_rr(p, 0, owner, DNS_T_A, 1, 300, ip, 4);
}

static void pk_cname(struct pk *p, const char *owner, const char *target)
{
	uint8_t w[WIRE_BUF];
	int l = name_to_wire(target, strlen(target), w);

	pk_rr(p, 0, owner, DNS_T_CNAME, 1, 300, w, (size_t)l);
}

static void pk_opt(struct pk *p, const char *owner, uint8_t ext, uint8_t ver)
{
	pk_name(p, owner ? owner : ".");
	pk_u16(p, DNS_T_OPT);
	pk_u16(p, 1232);
	pk_u8(p, ext);
	pk_u8(p, ver);
	pk_u16(p, 0);
	pk_u16(p, 0);
	pk_count(p, 2);
}

static void pk_soa(struct pk *p, int sec, const char *owner)
{
	uint8_t rd[600];
	int n = name_to_wire("ns1.example.test", 16, rd);

	n += name_to_wire("hostmaster.example.test", 23, rd + n);
	memset(rd + n, 0, 20);
	rd[n + 19] = 60;
	pk_rr(p, sec, owner, DNS_T_SOA, 1, 300, rd, (size_t)n + 20);
}

static int pk_parse(struct pk *p, struct dns_msg *m)
{
	return dns_parse(m, p->b, p->n);
}

#define QN "www.example.test"

static void t_rfc(void)
{
	static struct pk p;
	static struct dns_msg m;
	char txt[4096];

	/* RFC 2181 8: a TTL with the top bit set means 0 */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_rr(&p, 0, NULL, DNS_T_A, 1, 0x80000001u, "\xc0\0\2\1", 4);
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 1 && m.rr[0].ttl == 0,
	      "RFC 2181 8: TTL 0x80000001 -> 0 (got %u)", m.rr[0].ttl);

	/* RFC 1035 3.2.4: class other than IN is not our data */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_rr(&p, 0, NULL, DNS_T_A, 3, 300, "\x0a\0\0\1", 4);	/* CH */
	pk_a(&p, NULL, 7);
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 1 && m.rr[0].cls == 1,
	      "non-IN answer skipped (nan %u)", m.nan);

	/* RFC 1034 4.3.2 / RFC 5452 9.1: owner outside the CNAME chain */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	pk_a(&p, "victim.example.org", 66);
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 1, "out-of-chain answer skipped (nan %u)",
	      m.nan);
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, "victim.example.org", 66);
	CHECK(pk_parse(&p, &m) < 0, "reply with only unrelated answers is bogus");

	/* a CNAME chain in any order is kept whole */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, "c2.example.net", 9);
	pk_cname(&p, "c1.example.net", "c2.example.net");
	pk_cname(&p, NULL, "c1.example.net");
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 3, "out-of-order chain kept (nan %u)",
	      m.nan);
	/* ... but an A record at a name the chain never reaches is not */
	pk_a(&p, "c3.example.net", 10);
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 3, "A beside the chain skipped (nan %u)",
	      m.nan);

	/* RFC 1034 3.6.2: a CNAME loop terminates and keeps the records */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_cname(&p, NULL, "a.loop.test");
	pk_cname(&p, "a.loop.test", "b.loop.test");
	pk_cname(&p, "b.loop.test", QN);
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 3, "CNAME loop parsed (nan %u)", m.nan);

	/* RFC 2181 5: duplicate records count once */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	pk_a(&p, NULL, 1);
	pk_a(&p, QN, 1);	/* same name, uncompressed */
	pk_a(&p, NULL, 2);
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 2, "duplicates removed (nan %u)", m.nan);

	/* RFC 6891 6.1.1: OPT only once and only in the additional section */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	pk_opt(&p, NULL, 0, 0);
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 1, "one OPT accepted");
	pk_opt(&p, NULL, 0, 0);
	CHECK(pk_parse(&p, &m) < 0, "two OPT records rejected");
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	pk_opt(&p, "example.test", 0, 0);
	CHECK(pk_parse(&p, &m) < 0, "OPT with a non-root owner rejected");
	pk_start(&p, QN, DNS_T_A, 0);
	pk_rr(&p, 0, ".", DNS_T_OPT, 1232, 0, NULL, 0);
	pk_a(&p, NULL, 1);
	CHECK(pk_parse(&p, &m) < 0, "OPT in the answer section rejected");
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	pk_rr(&p, 1, ".", DNS_T_OPT, 1232, 0, NULL, 0);
	CHECK(pk_parse(&p, &m) < 0, "OPT in the authority section rejected");

	/* RFC 6891 6.1.3: extended RCODE = OPT TTL bits 24..31 above the 4 bits */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_opt(&p, NULL, 1, 0);			/* BADVERS = 16 */
	CHECK(pk_parse(&p, &m) == 0 && m.rcode == 16, "BADVERS seen (rcode %u)", m.rcode);
	pk_start(&p, QN, DNS_T_A, 3);
	pk_opt(&p, NULL, 0, 0);
	CHECK(pk_parse(&p, &m) == 0 && m.rcode == 3, "plain NXDOMAIN with OPT");

	/* RFC 1035 3.4.1 / 3.3: RDLENGTH must fit the type */
	{
		static const struct {
			uint16_t type;
			const char *rd;
			size_t n;
			const char *what;
		} bad[] = {
			{ DNS_T_A, "\1\2\3\4\5", 5, "A with 5 bytes" },
			{ DNS_T_A, "\1\2\3", 3, "A with 3 bytes" },
			{ DNS_T_AAAA, "\1\2\3\4", 4, "AAAA with 4 bytes" },
			{ DNS_T_CNAME, "\3cdn\4test\0X", 11, "CNAME with a trailing byte" },
			{ DNS_T_PTR, "", 0, "PTR without RDATA" },
			{ DNS_T_NS, "\3cdn\4te", 7, "NS name running past RDLENGTH" },
			{ DNS_T_MX, "\0\12\2mx\4test\0\0", 12, "MX with a trailing byte" },
			{ DNS_T_MX, "\0", 1, "MX with 1 byte" },
			{ DNS_T_SRV, "\0\1\0\2\0\3\3srv\4test\0\1", 17, "SRV with a trailing byte" },
			{ DNS_T_TXT, "", 0, "empty TXT" },
			{ DNS_T_TXT, "\5abc", 4, "TXT string past RDLENGTH" },
			{ DNS_T_CAA, "\0\0", 2, "CAA with an empty tag" },
			{ DNS_T_CAA, "\0\11issue", 7, "CAA tag past RDLENGTH" },
			{ DNS_T_SOA, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 21,
			  "SOA with 2 names and 19 bytes" },
		};

		for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
			pk_start(&p, QN, bad[i].type, 0);
			pk_rr(&p, 0, NULL, bad[i].type, 1, 300, bad[i].rd, bad[i].n);
			CHECK(pk_parse(&p, &m) < 0, "malformed %s rejected", bad[i].what);
		}
	}

	/* RFC 1035 4.1.4: forward pointer / pointer into the header in an owner */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_u16(&p, 0xc000 | (unsigned)(p.n + 16));	/* forward */
	pk_u16(&p, DNS_T_A); pk_u16(&p, 1); pk_u32(&p, 300); pk_u16(&p, 4); pk_u32(&p, 1);
	pk_u8(&p, 0);
	pk_count(&p, 0);
	CHECK(pk_parse(&p, &m) < 0, "owner with a forward pointer rejected");
	pk_start(&p, QN, DNS_T_A, 0);
	pk_u16(&p, 0xc002);				/* into the header */
	pk_u16(&p, DNS_T_A); pk_u16(&p, 1); pk_u32(&p, 300); pk_u16(&p, 4); pk_u32(&p, 1);
	pk_count(&p, 0);
	CHECK(pk_parse(&p, &m) < 0, "owner pointing into the header rejected");

	/* RFC 1035 3.1: an owner over 255 octets after expansion */
	{
		size_t at, at2;

		pk_start(&p, QN, DNS_T_A, 0);
		pk_a(&p, NULL, 1);
		/* 4 x 63-byte labels at the end of an A record's RDATA area: build
		 * a name of 3 x 63 labels, then one that adds 63 more by pointer */
		pk_rr(&p, 2, NULL, 99, 1, 0, NULL, 0);	/* a carrier in AR */
		at = p.n;
		for (int k = 0; k < 3; k++) {
			pk_u8(&p, 63);
			for (int i = 0; i < 63; i++)
				pk_u8(&p, 'a');
		}
		pk_u8(&p, 0);
		/* rewrite the carrier as an unknown-type record holding that name */
		pk_set16(&p, at - 2, (unsigned)(p.n - at));
		at2 = p.n;
		pk_u8(&p, 63);
		for (int i = 0; i < 63; i++)
			pk_u8(&p, 'b');
		pk_u16(&p, 0xc000 | (unsigned)at);	/* 64 + 192 + 1 = 257 */
		pk_u16(&p, DNS_T_A); pk_u16(&p, 1); pk_u32(&p, 300); pk_u16(&p, 4);
		pk_u32(&p, 1);
		pk_count(&p, 2);
		(void)at2;
		CHECK(pk_parse(&p, &m) < 0, "owner of 257 octets rejected");
	}

	/* RFC 1035 4.1: section counts beyond the packet (no TC) */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	pk_set16(&p, 10, 3);				/* ARCOUNT 3, nothing there */
	CHECK(pk_parse(&p, &m) < 0, "ARCOUNT beyond the packet rejected");
	p.b[2] |= DNS_F_TC >> 8;
	CHECK(pk_parse(&p, &m) == 0 && m.nan == 1, "... but fine with TC=1");

	/* RFC 1035 4.1.2: the question itself */
	pk_start(&p, QN, DNS_T_A, 0);
	p.n = 12;
	for (int k = 0; k < 5; k++) {
		pk_u8(&p, 60);
		for (int i = 0; i < 60; i++)
			pk_u8(&p, 'q');
	}
	pk_u8(&p, 0);
	pk_u16(&p, 1);
	pk_u16(&p, 1);
	CHECK(pk_parse(&p, &m) < 0, "question name of 306 octets rejected");

	/* RFC 2308 / RFC 2181 6.1: authority records must belong to the name */
	pk_start(&p, QN, DNS_T_A, 3);
	pk_soa(&p, 1, "example.test");
	pk_soa(&p, 1, "victim.example.org");
	CHECK(pk_parse(&p, &m) == 0 && m.nrr == 1 && m.nan == 0,
	      "out-of-bailiwick SOA skipped (nrr %u)", m.nrr);

	/* rdata_key: two different large TXT records must not collide */
	{
		uint8_t rd[2][1200];
		uint32_t k[2];

		for (int v = 0; v < 2; v++) {
			for (int s = 0; s < 4; s++) {
				rd[v][s * 255] = 254;
				memset(rd[v] + s * 255 + 1, 'x', 254);
			}
			rd[v][1100] = (uint8_t)('a' + v);
			pk_start(&p, QN, DNS_T_TXT, 0);
			pk_rr(&p, 0, NULL, DNS_T_TXT, 1, 300, rd[v], 1020);
			CHECK(pk_parse(&p, &m) == 0 && m.nan == 1, "big TXT parses");
			k[v] = dns_rdata_key(&m, &m.rr[0]);
		}
		/* identical first 1020 bytes: make them differ inside the text */
		rd[1][500] = 'y';
		pk_start(&p, QN, DNS_T_TXT, 0);
		pk_rr(&p, 0, NULL, DNS_T_TXT, 1, 300, rd[1], 1020);
		pk_parse(&p, &m);
		k[1] = dns_rdata_key(&m, &m.rr[0]);
		CHECK(k[0] != k[1], "rdata_key of large TXT values differs");
	}
	(void)txt;
}

/* the same rules through the new helpers and flags */
static void t_rfc2(void)
{
	static struct pk p;
	static struct dns_msg m;
	char txt[512];
	uint8_t w[WIRE_BUF], z[WIRE_BUF];
	int wl, zl;

	/* RFC 1035 4.1.1: QR and OPCODE */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	CHECK(!pk_parse(&p, &m) && dns_reply_ok(&m), "QR=1 QUERY is a reply");
	p.b[2] &= 0x7f;
	CHECK(!pk_parse(&p, &m) && !dns_reply_ok(&m), "QR=0 is not a reply");
	p.b[2] |= 0x80 | (2 << 3);			/* OPCODE STATUS */
	CHECK(!pk_parse(&p, &m) && !dns_reply_ok(&m), "OPCODE 2 is not a reply");

	/* the loop flag, and the cap on the chain */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_cname(&p, NULL, "a.loop.test");
	pk_cname(&p, "a.loop.test", QN);
	CHECK(!pk_parse(&p, &m) && m.cname_loop && m.nan == 2, "loop flagged");
	pk_start(&p, QN, DNS_T_A, 0);
	pk_cname(&p, NULL, "c1.chain.test");
	for (int i = 1; i < 40; i++) {
		char a[32], b[32];

		snprintf(a, sizeof(a), "c%d.chain.test", i);
		snprintf(b, sizeof(b), "c%d.chain.test", i + 1);
		pk_cname(&p, a, b);
	}
	pk_a(&p, "c40.chain.test", 1);
	CHECK(!pk_parse(&p, &m) && m.cname_loop && m.nan == DNS_CHAIN_MAX,
	      "chain cut at %d names (nan %u)", DNS_CHAIN_MAX, m.nan);
	/* a duplicated CNAME is not a loop */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_cname(&p, NULL, "c1.example.net");
	pk_cname(&p, NULL, "c1.example.net");
	pk_a(&p, "c1.example.net", 1);
	CHECK(!pk_parse(&p, &m) && !m.cname_loop && m.nan == 2, "dup CNAME, no loop");

	/* QTYPE CNAME: the chain is not followed (RFC 1034 4.3.2 3a) */
	pk_start(&p, QN, DNS_T_CNAME, 0);
	pk_cname(&p, NULL, "c1.example.net");
	pk_a(&p, "c1.example.net", 1);
	CHECK(!pk_parse(&p, &m) && m.nan == 1 && m.rr[0].type == DNS_T_CNAME,
	      "QTYPE CNAME keeps only the CNAME");

	/* DNAME above the name stays with its synthesized CNAME (RFC 6672) */
	{
		uint8_t t[WIRE_BUF];
		int tl = name_to_wire("example.net", 11, t);

		pk_start(&p, QN, DNS_T_A, 0);
		pk_rr(&p, 0, "example.test", DNS_T_DNAME, 1, 300, t, (size_t)tl);
		pk_cname(&p, NULL, "www.example.net");
		pk_a(&p, "www.example.net", 5);
		pk_rr(&p, 0, "other.test", DNS_T_DNAME, 1, 300, t, (size_t)tl);
		CHECK(!pk_parse(&p, &m) && m.nan == 3, "DNAME chain (nan %u)", m.nan);
	}

	/* RFC 8482 / ANY: every record at the name answers, HINFO prints */
	pk_start(&p, QN, DNS_T_ANY, 0);
	pk_rr(&p, 0, NULL, DNS_T_HINFO, 1, 3789, "\7RFC8482\0", 9);
	CHECK(!pk_parse(&p, &m) && m.nan == 1 && dns_type_answers(m.rr[0].type, m.qtype) &&
	      dns_rdata_text(&m, &m.rr[0], txt, sizeof(txt)) > 0 &&
	      !strcmp(txt, "\"RFC8482\" \"\""), "ANY -> HINFO '%s'", txt);
	CHECK(!dns_type_answers(DNS_T_CNAME, DNS_T_A) && dns_type_answers(DNS_T_A, DNS_T_A),
	      "type match");
	pk_start(&p, QN, DNS_T_ANY, 0);
	pk_rr(&p, 0, NULL, DNS_T_HINFO, 1, 3789, "\7RFC8482", 8);
	CHECK(pk_parse(&p, &m) < 0, "HINFO with one string rejected");

	/* referral: NS of an ancestor zone in the authority section is kept */
	{
		uint8_t ns[WIRE_BUF];
		int nl = name_to_wire("ns.example.test", 15, ns);

		pk_start(&p, QN, DNS_T_A, 0);
		p.b[3] = 0;
		pk_rr(&p, 1, "example.test", DNS_T_NS, 1, 300, ns, (size_t)nl);
		pk_rr(&p, 1, "evil.test", DNS_T_NS, 1, 300, ns, (size_t)nl);
		CHECK(!pk_parse(&p, &m) && m.nrr == 1 && m.nan == 0 && m.skipped == 1,
		      "referral NS kept, unrelated NS skipped");
	}

	/* OPT fields */
	pk_start(&p, QN, DNS_T_A, 0);
	pk_a(&p, NULL, 1);
	pk_opt(&p, NULL, 0, 0);
	CHECK(!pk_parse(&p, &m) && m.edns && m.edns_udp == 1232 && m.edns_version == 0,
	      "OPT fields");
	CHECK(!strcmp(dns_rcode_name(DNS_R_BADVERS, txt), "BADVERS"), "BADVERS name");

	/* the question must be uncompressed */
	pk_start(&p, QN, DNS_T_A, 0);
	p.n = 12;
	pk_u16(&p, 0xc00c);
	pk_u16(&p, 1);
	pk_u16(&p, 1);
	CHECK(pk_parse(&p, &m) < 0, "compressed question rejected");

	/* names never sent: RFC 7686, RFC 6761 6.3 */
	wl = name_to_wire("abc.onion", 9, w);
	CHECK(dns_wire_special(w, (size_t)wl), ".onion is special");
	wl = name_to_wire("x.LocalHost.", 12, w);
	CHECK(dns_wire_special(w, (size_t)wl), ".localhost is special");
	wl = name_to_wire("onion.example", 13, w);
	CHECK(!dns_wire_special(w, (size_t)wl), "onion.example is not");
	wl = name_to_wire("xonion", 6, w);
	CHECK(!dns_wire_special(w, (size_t)wl), "xonion is not");
	CHECK(!dns_wire_special((const uint8_t *)"", 1), "root is not");

	/* sub-domain test is label-wise and case-insensitive */
	wl = name_to_wire("a.B.example.COM", 15, w);
	zl = name_to_wire("example.com", 11, z);
	CHECK(dns_wire_is_sub(w, (size_t)wl, z, (size_t)zl), "a.b.example.com under example.com");
	CHECK(dns_wire_is_sub(z, (size_t)zl, z, (size_t)zl), "a name is under itself");
	CHECK(dns_wire_is_sub(w, (size_t)wl, (const uint8_t *)"", 1), "all under the root");
	zl = name_to_wire("ample.com", 9, z);
	CHECK(!dns_wire_is_sub(w, (size_t)wl, z, (size_t)zl), "not on a label boundary");
}

int main(void)
{
	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "arch tiers vs scalar", t_arch }, { "dns wire + fuzz", t_dns },
		{ "RFC reply rules", t_rfc },
		{ "RFC helpers and flags", t_rfc2 },
		{ "cidr algebra + permutation", t_cidr },
		{ "aggregation", t_aggregate }, { "spsc ring + eventcount", t_spsc },
		{ "byte ring", t_bring }, { "pattern + checkpoint", t_pattern_ckpt },
	};

	if (arch_init(NULL))
		return 1;
	dns_init();
	rng_seed(&R, 20261124);
	printf("unit: tiers available:");
	for (int i = 0; i < SIMD_NLEVELS; i++)
		if (arch_tier(i))
			printf(" %s", simd_level_name(i));
	printf("\n");
	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		int before = fails;
		uint64_t t0 = now_ns();

		tests[i].fn();
		printf("  %-30s %s (%.1f s)\n", tests[i].name,
		       fails == before ? "ok" : "FAILED", (double)(now_ns() - t0) / 1e9);
	}
	printf("unit: %d checks, %d failures\n", checks, fails);
	return fails ? 1 : 0;
}
