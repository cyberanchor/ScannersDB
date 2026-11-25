/*
 * fuzz.c - time-boxed fuzzing of every parser that sees untrusted input.
 *
 *   tests/fuzz [SECONDS] [SEED]      (make fuzz: 60 s under ASan+UBSan)
 *
 * Targets, round robin:
 *   reply      dns_parse + rdata text + name expansion + question check on
 *              random, structured and mutated replies (compression
 *              pointers, truncated RDATA, label types 0x40/0x80, ...)
 *   name       name_to_wire on every SIMD tier vs the scalar reference,
 *              dns_wire_to_text round trip
 *   cidr       cidr_parse / ip4_parse on random and near-valid text
 *   pattern    pattern_check + pattern formatting
 *   lines      the line reader on random files (no newline, NUL bytes,
 *              CR, very long lines)
 *   asn        IRRd, RIPE whois, RIPEstat JSON, chunked and whole HTTP
 *              responses: valid replies, cut at a random byte, mutated
 *
 * Any crash, sanitizer report or failed invariant stops the run with the
 * seed and iteration, so the input can be reproduced.
 */
#include "app.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static struct rng R;
static uint64_t iter;
static volatile uint64_t sink;

static uint64_t rnd(void)
{
	return rng_next(&R);
}

static __noreturn void fail(const char *what)
{
	fprintf(stderr, "fuzz: %s at iteration %llu\n", what, (unsigned long long)iter);
	abort();
}

/* A plausible reply: header, question, then RRs with random tweaks. */
static size_t gen_reply(uint8_t *p, size_t cap)
{
	size_t n = 12;
	int nrr = (int)(rnd() % 8);

	memset(p, 0, 12);
	p[2] = 0x80 | (uint8_t)(rnd() & 0x07);
	p[3] = (uint8_t)(rnd() & 0x8f);
	p[5] = rnd() % 8 ? 1 : (uint8_t)rnd();
	p[7] = (uint8_t)nrr;
	p[9] = (uint8_t)(rnd() % 3);
	/* question name */
	for (int l = 0; l < 1 + (int)(rnd() % 5) && n < 200; l++) {
		int len = 1 + (int)(rnd() % 20);

		p[n++] = (uint8_t)len;
		for (int i = 0; i < len; i++)
			p[n++] = (uint8_t)('a' + rnd() % 26);
	}
	p[n++] = 0;
	p[n++] = 0;
	p[n++] = (uint8_t)(rnd() % 2 ? 12 : rnd());
	p[n++] = 0;
	p[n++] = 1;
	for (int r = 0; r < nrr + p[9] && n + 60 < cap; r++) {
		static const uint16_t types[] = { 1, 2, 5, 6, 12, 15, 16, 28, 33,
						  39, 257, 99, 0 };
		uint16_t ty = types[rnd() % ARRAY_SIZE(types)];
		size_t rdl_at;

		if (rnd() % 4) {
			p[n++] = 0xc0;
			p[n++] = (uint8_t)(rnd() % 4 ? 12 : rnd());	/* maybe bad */
		} else {
			p[n++] = 0;
		}
		p[n++] = (uint8_t)(ty >> 8);
		p[n++] = (uint8_t)ty;
		p[n++] = 0;
		p[n++] = 1;
		for (int i = 0; i < 4; i++)
			p[n++] = (uint8_t)rnd();
		rdl_at = n;
		n += 2;
		size_t rl = (size_t)(rnd() % 40);

		for (size_t i = 0; i < rl && n < cap; i++)
			p[n++] = (uint8_t)(rnd() % 3 ? rnd() % 64 : rnd());
		if (rnd() % 5 == 0 && n + 2 < cap) {
			p[n++] = 0xc0 | (uint8_t)(rnd() & 0x3f);
			p[n++] = (uint8_t)rnd();
		}
		size_t real = n - rdl_at - 2;

		if (rnd() % 8 == 0)
			real += rnd() % 30;		/* lie about RDLENGTH */
		p[rdl_at] = (uint8_t)(real >> 8);
		p[rdl_at + 1] = (uint8_t)real;
	}
	return n;
}

static void t_reply(void)
{
	static uint8_t buf[DNS_RX_MAX + WIRE_BUF];
	uint8_t w[WIRE_BUF], q[WIRE_BUF];
	char txt[4096];
	struct dns_msg m;
	size_t n;

	switch (rnd() % 3) {
	case 0:
		n = rnd() % 700;
		for (size_t i = 0; i < n; i++)
			buf[i] = (uint8_t)rnd();
		break;
	case 1:
		n = gen_reply(buf, 1400);
		break;
	default:
		n = gen_reply(buf, 1400);
		for (int k = 0; k < 1 + (int)(rnd() % 4); k++)
			buf[rnd() % n] = (uint8_t)rnd();
		if (rnd() % 4 == 0)
			n = rnd() % (n + 1);			/* truncate */
		break;
	}
	if (dns_parse(&m, buf, n))
		return;
	if (m.nrr > DNS_MAX_RR || m.nan > m.nrr)
		fail("rr counts");
	for (unsigned i = 0; i < m.nrr; i++) {
		const struct dns_rr *rr = &m.rr[i];
		int l;

		if ((size_t)rr->rd_off + rr->rdlen > n)
			fail("rdata outside the packet");
		l = dns_rdata_text(&m, rr, txt, sizeof(txt));
		if (l >= 0 && (size_t)l != strlen(txt))
			fail("rdata length");
		for (int k = 0; l > 0 && k < l; k++)
			if (txt[k] == '\n' || txt[k] == '\t' || txt[k] == 0)
				fail("unescaped control byte in rdata text");
		l = dns_name_expand(m.buf, m.len, rr->name_off, w);
		if (l > 255)
			fail("expanded name too long");
		if (l > 0 && dns_wire_to_text(w, txt, sizeof(txt)) < 0)
			fail("wire_to_text of a valid name");
		sink += dns_rdata_key(&m, rr);
	}
	memset(q, 0, sizeof(q));
	sink += dns_question_matches(&m, q, 1, 12);
}

static void t_name(void)
{
	static const char al[] = "abcXYZ019-_.\\ \t\x01\x7f\x80\xff";
	const struct arch_ops *ref = arch_tier(SIMD_SCALAR);
	char t[300];
	uint8_t a[WIRE_BUF], b[WIRE_BUF];
	char back[1200];
	size_t n = rnd() % 270;

	for (size_t i = 0; i < n; i++)
		t[i] = rnd() % 4 ? (char)('a' + rnd() % 26) : al[rnd() % (sizeof(al) - 1)];
	int r0 = name_to_wire_ops(ref, t, n, a);

	for (int lv = 1; lv < SIMD_NLEVELS; lv++) {
		const struct arch_ops *op = arch_tier(lv);

		if (!op)
			continue;
		int r1 = name_to_wire_ops(op, t, n, b);

		if (r1 != r0 || (r0 > 0 && memcmp(a, b, (size_t)r0)))
			fail("SIMD tier disagrees with scalar");
	}
	if (r0 > 0) {
		if (r0 > 255 || a[r0 - 1] != 0)
			fail("wire name not terminated");
		if (dns_wire_to_text(a, back, sizeof(back)) < 0)
			fail("wire_to_text");
	}
}

static void t_cidr(void)
{
	char t[64];
	size_t n = rnd() % 40;
	struct range r;
	uint32_t ip;

	for (size_t i = 0; i < n; i++) {
		static const char al[] = "0123456789./-  x";

		t[i] = al[rnd() % (sizeof(al) - 1)];
	}
	if (!cidr_parse(t, n, &r) && r.lo > r.hi)
		fail("range lo > hi");
	sink += ip4_parse(t, n, &ip);
}

/* A valid reply of @kind (asn_parse_test), then cut and/or mutated. */
static void t_asn(void)
{
	static char b[8192];
	int kind = (int)(rnd() % 6);
	size_t n = 0, np = 1 + rnd() % 30;
	char pf[np][24];
	struct cidr_set s;

	for (size_t i = 0; i < np; i++)
		snprintf(pf[i], sizeof(pf[i]), "%u.%u.%u.0/%u", (unsigned)(rnd() % 256),
			 (unsigned)(rnd() % 256), (unsigned)(rnd() % 256),
			 (unsigned)(8 + rnd() % 25));
	switch (kind) {
	case 0:
		for (size_t i = 0; i < np; i++)
			n += (size_t)snprintf(b + n, sizeof(b) - n, "%zx\r\n%s\r\n",
					      strlen(pf[i]), pf[i]);
		n += (size_t)snprintf(b + n, sizeof(b) - n, "0\r\n\r\n");
		break;
	case 1:
		n += (size_t)snprintf(b + n, sizeof(b) - n, "{\"data\":{\"prefixes\":[");
		for (size_t i = 0; i < np; i++)
			n += (size_t)snprintf(b + n, sizeof(b) - n, "%s{\"prefix\": \"%s\"}",
					      i ? "," : "", pf[i]);
		n += (size_t)snprintf(b + n, sizeof(b) - n, "]}}");
		break;
	case 2: {
		char d[1024];
		size_t dl = 0;

		for (size_t i = 0; i < np; i++)
			dl += (size_t)snprintf(d + dl, sizeof(d) - dl, "%s%s", i ? " " : "", pf[i]);
		n = (size_t)snprintf(b, sizeof(b), "A%zu\n%s\nC\n", dl + 1, d);
		break;
	}
	case 3:
		for (size_t i = 0; i < np; i++)
			n += (size_t)snprintf(b + n, sizeof(b) - n, "route:  %s\norigin: AS1\n\n",
					      pf[i]);
		break;
	default:
		n = (size_t)snprintf(b, sizeof(b), "HTTP/1.1 200 OK\r\n%s\r\n\r\n%s",
				     rnd() % 2 ? "Content-Length: 12" :
				     "Transfer-Encoding: chunked", "c\r\n0123456789ab\r\n0\r\n\r\n");
		break;
	}
	if (n >= sizeof(b))
		n = sizeof(b) - 1;
	if (rnd() % 2)
		n = rnd() % (n + 1);			/* connection cut */
	for (int m = (int)(rnd() % 4); m > 0 && n; m--)
		b[rnd() % n] = rnd() % 3 ? "0123456789./ \n\rACD:\"x"[rnd() % 21] : (char)rnd();
	b[n] = 0;
	cidr_init(&s);
	long r = asn_parse_test(kind, b, strlen(b), &s);

	for (size_t i = 0; i < s.n; i++)
		if (s.r[i].lo > s.r[i].hi)
			fail("asn: range lo > hi");
	if ((kind == 0 || kind >= 4) && r > (long)n)
		fail("asn: decoded body longer than the input");
	cidr_free(&s);
}

static void t_pattern(void)
{
	char f[80], err[128];
	size_t n = rnd() % 60;
	uint16_t ty = DNS_T_A;

	for (size_t i = 0; i < n; i++) {
		static const char al[] = "ab.%0x8dX%-%%9";

		f[i] = al[rnd() % (sizeof(al) - 1)];
	}
	f[n] = 0;
	if (pattern_check(f, err, sizeof(err)))
		return;
	struct source *s = src_pattern(f, rnd() % 1000, 1000 + rnd() % 50, &ty, 1, 0);
	struct task *t = xaligned_alloc(16, sizeof(*t));

	while (s && s->next(s, t) == 1)
		if (t->qlen == 0 || t->qname[t->qlen - 1] != 0)
			fail("pattern produced a bad wire name");
	if (s)
		s->destroy(s);
	free(t);
}

static void t_lines(const char *path)
{
	int fd = open(path, O_WRONLY | O_TRUNC | O_CREAT, 0600);
	size_t n = rnd() % 30000;
	char *b = xmalloc(n + 1);
	struct lreader lr;
	const char *line;
	size_t len;

	for (size_t i = 0; i < n; i++) {
		uint64_t x = rnd() % 100;

		b[i] = x < 3 ? '\n' : x < 4 ? '\r' : x < 5 ? 0 : (char)('a' + x % 26);
	}
	if (rnd() % 3 == 0 && n > 9000)
		memset(b, 'z', 9000);		/* one line over LR_MAX_LINE */
	if (write(fd, b, n) != (ssize_t)n)
		fail("write");
	close(fd);
	if (lr_open(&lr, path))
		fail("lr_open");
	size_t total = 0;

	while (lr_next(&lr, &line, &len) > 0) {
		if (len > LR_MAX_LINE)
			fail("line longer than the limit");
		total += len;
	}
	if (total > n)
		fail("line reader returned more bytes than the file has");
	lr_close(&lr);
	free(b);
}

int main(int argc, char **argv)
{
	double secs = argc > 1 ? atof(argv[1]) : 10;
	uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 0) : (uint64_t)now_ns();
	char path[] = "/tmp/dnsfast-fuzz-XXXXXX";
	int fd = mkstemp(path);
	uint64_t end, cnt[6] = { 0 };

	if (fd < 0 || arch_init(NULL))
		return 1;
	close(fd);
	dns_init();
	g_log_level = LOG_ERR;
	rng_seed(&R, seed);
	end = now_ns() + (uint64_t)(secs * 1e9);
	fprintf(stderr, "fuzz: seed %llu, %.0f s\n", (unsigned long long)seed, secs);
	for (iter = 0; now_ns() < end; iter++) {
		int t = (int)(iter % 64);

		if (t < 37) {
			t_reply();
			cnt[0]++;
		} else if (t < 40) {
			t_asn();
			cnt[5]++;
		} else if (t < 54) {
			t_name();
			cnt[1]++;
		} else if (t < 60) {
			t_cidr();
			cnt[2]++;
		} else if (t < 63) {
			t_pattern();
			cnt[3]++;
		} else if (iter % 4096 == 63) {
			t_lines(path);
			cnt[4]++;
		}
	}
	unlink(path);
	printf("fuzz: %llu iterations: reply %llu, name %llu, cidr %llu, pattern %llu, "
	       "lines %llu, asn %llu; no failures\n", (unsigned long long)iter,
	       (unsigned long long)cnt[0], (unsigned long long)cnt[1],
	       (unsigned long long)cnt[2], (unsigned long long)cnt[3],
	       (unsigned long long)cnt[4], (unsigned long long)cnt[5]);
	return 0;
}
