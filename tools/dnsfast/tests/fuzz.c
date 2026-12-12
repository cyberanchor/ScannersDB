/*
 * fuzz.c - time-boxed fuzzing of every parser that sees untrusted input.
 *
 *   tests/fuzz [SECONDS] [SEED]      (make fuzz: 60 s under ASan+UBSan)
 *
 * Targets, round robin:
 *   reply      dns_parse + rdata text + name expansion + question check on
 *              random, structured and mutated replies (compression
 *              pointers, truncated RDATA, label types 0x40/0x80, ...)
 *   rfc        a valid reply built per RFC (CNAME chain in any case and
 *              compression, SOA of an enclosing zone, glue, OPT), then at
 *              most one rule broken (TTL top bit, class, owner outside the
 *              chain, duplicate, two OPT, OPT in the answer or with an
 *              owner, RDLENGTH, forward/header pointer, owner > 255,
 *              counts, counts + TC, CNAME loop, extended RCODE, trailing
 *              bytes); the parser must reject exactly the bogus ones, keep
 *              exactly the right records, and every name, TXT string and
 *              RFC 3597 value must round-trip through its text form
 *   asn        asn_parse_test(): chunked decoding, RIPEstat JSON, IRRd,
 *              RIPE whois, near-valid and random
 *   ckpt       ckpt_read() on near-valid and damaged checkpoints: what it
 *              accepts must be exactly what the text says
 *   authns     authns_cache_parse() on the NS discovery cache: a random
 *              valid file must round-trip; flipped bits, cuts and junk must
 *              not crash it, and damage behind a recomputed checksum (an
 *              extra set, a member or set number out of range, unknown
 *              flags, a bad size) must be refused by the structure checks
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

#include <arpa/inet.h>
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

static char g_path[] = "/tmp/dnsfast-fuzz-XXXXXX";

static __noreturn void fail(const char *what)
{
	fprintf(stderr, "fuzz: %s at iteration %llu\n", what, (unsigned long long)iter);
	unlink(g_path);		/* the scratch file is not evidence */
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
		if (rr->cls != DNS_C_IN || rr->type == DNS_T_OPT || rr->ttl > 0x7fffffffu)
			fail("kept a record the RFCs exclude");
		if (dns_rdata_check(&m, rr))
			fail("kept a record with malformed RDATA");
		l = dns_rdata_text(&m, rr, txt, sizeof(txt));
		if (l >= 0 && (size_t)l != strlen(txt))
			fail("rdata length");
		for (int k = 0; l > 0 && k < l; k++)
			if ((uint8_t)txt[k] < 0x20 || (uint8_t)txt[k] >= 0x7f)
				fail("unescaped control byte in rdata text");
		if (l > 3 && !strncmp(txt, "\\# ", 3)) {
			static const uint16_t known[] = { DNS_T_A, DNS_T_NS, DNS_T_CNAME,
				DNS_T_SOA, DNS_T_PTR, DNS_T_HINFO, DNS_T_MX, DNS_T_TXT,
				DNS_T_AAAA, DNS_T_SRV, DNS_T_DNAME, DNS_T_CAA };

			for (size_t k = 0; k < ARRAY_SIZE(known); k++)
				if (rr->type == known[k])
					fail("known type printed in RFC 3597 form after validation");
		}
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

/* ---------------------------------------------------------------------- */
/* RFC generator: a valid reply, then one rule broken at a time            */
/* ---------------------------------------------------------------------- */

/* presentation name (dns_wire_to_text output) back to wire; -1 if bad */
static int text_wire(const char *s, size_t n, uint8_t *out)
{
	size_t o = 1, lab = 0;

	if (n == 1 && s[0] == '.') {
		out[0] = 0;
		return 1;
	}
	for (size_t i = 0; i < n; i++) {
		unsigned c = (uint8_t)s[i];

		if (c == '.') {
			if (o - lab - 1 == 0 || o - lab - 1 > 63)
				return -1;
			out[lab] = (uint8_t)(o - lab - 1);
			lab = o++;
			continue;
		}
		if (c == '\\') {
			if (i + 3 < n + 0 && s[i + 1] >= '0' && s[i + 1] <= '9') {
				c = (unsigned)(s[i + 1] - '0') * 100 + (unsigned)(s[i + 2] - '0') * 10 +
				    (unsigned)(s[i + 3] - '0');
				i += 3;
			} else if (i + 1 < n) {
				c = (uint8_t)s[++i];
			} else {
				return -1;
			}
		} else if (c <= 0x20 || c >= 0x7f) {
			return -1;	/* must have been escaped */
		}
		if (o >= 255)
			return -1;
		out[o++] = (uint8_t)c;
	}
	if (o - lab - 1 == 0 || o - lab - 1 > 63)
		return -1;
	out[lab] = (uint8_t)(o - lab - 1);
	out[o++] = 0;
	return (int)o;
}

/* "a" "b c" -> character-strings; Return: bytes or -1 */
static int text_strings(const char *s, size_t n, uint8_t *out, int *count)
{
	size_t i = 0, o = 0;

	*count = 0;
	while (i < n) {
		size_t lenat;

		if (*count && s[i++] != ' ')
			return -1;
		if (i >= n || s[i++] != '"')
			return -1;
		lenat = o++;
		while (i < n && s[i] != '"') {
			unsigned c = (uint8_t)s[i++];

			if (c == '\\') {
				if (i + 2 < n && s[i] >= '0' && s[i] <= '9') {
					c = (unsigned)(s[i] - '0') * 100 + (unsigned)(s[i + 1] - '0') * 10 +
					    (unsigned)(s[i + 2] - '0');
					i += 3;
				} else if (i < n) {
					c = (uint8_t)s[i++];
				}
			} else if (c < 0x20 || c >= 0x7f) {
				return -1;
			}
			out[o++] = (uint8_t)c;
		}
		if (i >= n)
			return -1;
		i++;	/* closing quote */
		if (o - lenat - 1 > 255)
			return -1;
		out[lenat] = (uint8_t)(o - lenat - 1);
		(*count)++;
	}
	return (int)o;
}

struct gname {
	uint8_t w[WIRE_BUF];
	int len;
};

struct grr {
	int sec;			/* 0 AN, 1 NS, 2 AR */
	struct gname owner;
	bool owner_q;			/* write as a pointer to the question */
	uint16_t type, cls;
	uint32_t ttl;
	uint8_t pre[64];		/* fixed part before the name (MX, SRV) */
	int npre;
	struct gname nm[2];		/* names inside the RDATA */
	int nnm;
	uint8_t post[600];		/* fixed part after the names / opaque */
	int npost;
	bool leaf;			/* not a CNAME in the chain */
	bool drop;			/* the parser must leave it out */
};

#define GMAX 48

struct gen {
	struct grr r[GMAX];
	int n;
	struct gname q, chain[8];
	int nchain;
	uint16_t qtype, flags;
	/* serializer dictionary: every name suffix written uncompressed */
	struct {
		uint8_t w[WIRE_BUF];
		int len;
		size_t off;
	} dict[512];
	int nd;
};

static void g_label(uint8_t *p, int len, bool hostile)
{
	static const char al[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

	for (int i = 0; i < len; i++)
		p[i] = hostile && rnd() % 5 == 0 ? (uint8_t)rnd() : (uint8_t)al[rnd() % (sizeof(al) - 1)];
}

/* random name of at most @max wire octets under @suffix (may be root) */
static void g_name(struct gname *g, const struct gname *suffix, int max, bool hostile)
{
	int o = 0, labels = 1 + (int)(rnd() % 4);
	int room = max - (suffix ? suffix->len : 1);

	for (int l = 0; l < labels && room > 1; l++) {
		int len = 1 + (int)(rnd() % (rnd() % 8 ? 12 : 63));

		if (len + 1 > room)
			len = room - 1;
		if (len < 1)
			break;
		g->w[o] = (uint8_t)len;
		g_label(g->w + o + 1, len, hostile);
		o += 1 + len;
		room -= 1 + len;
	}
	if (suffix) {
		memcpy(g->w + o, suffix->w, (size_t)suffix->len);
		o += suffix->len;
	} else {
		g->w[o++] = 0;
	}
	g->len = o;
}

static void g_case(struct gname *g)	/* same name, other case: RFC 4343 */
{
	for (int i = 0; i < g->len; i++)
		if (rnd() % 3 == 0 && (unsigned)((g->w[i] | 0x20) - 'a') < 26u)
			g->w[i] ^= 0x20;
}

static int g_ancestor(const struct gname *g, struct gname *a)	/* random ancestor */
{
	int off = 0, n = 0, offs[128];

	while (g->w[off]) {
		offs[n++] = off;
		off += 1 + g->w[off];
	}
	offs[n++] = off;
	off = offs[rnd() % (uint64_t)n];
	a->len = g->len - off;
	memcpy(a->w, g->w + off, (size_t)a->len);
	return a->len;
}

static bool g_eq(const struct gname *a, const struct gname *b)
{
	if (a->len != b->len)
		return false;
	for (int i = 0; i < a->len; i++)
		if (((unsigned)(a->w[i] - 'A') < 26u ? a->w[i] | 0x20 : a->w[i]) !=
		    ((unsigned)(b->w[i] - 'A') < 26u ? b->w[i] | 0x20 : b->w[i]))
			return false;
	return true;
}

/* would record @k be a duplicate (RFC 2181 5) of an earlier one? */
static bool g_isdup(const struct gen *g, int k)
{
	const struct grr *x = &g->r[k];

	for (int i = 0; i < k; i++) {
		const struct grr *y = &g->r[i];

		if (y->sec == x->sec && y->type == x->type && g_eq(&y->owner, &x->owner) &&
		    y->npre == x->npre && y->nnm == x->nnm && y->npost == x->npost &&
		    !memcmp(y->pre, x->pre, (size_t)x->npre) &&
		    !memcmp(y->post, x->post, (size_t)x->npost) &&
		    (x->nnm < 1 || g_eq(&y->nm[0], &x->nm[0])) &&
		    (x->nnm < 2 || g_eq(&y->nm[1], &x->nm[1])))
			return true;
	}
	return false;
}

static void g_put16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

/* write a name with suffix compression against the dictionary */
static size_t g_write_name(struct gen *g, uint8_t *pkt, size_t n, const struct gname *nm,
			   bool compress)
{
	int off = 0;

	while (nm->w[off]) {
		if (compress && rnd() % 4) {
			for (int d = 0; d < g->nd; d++)
				if (g->dict[d].len == nm->len - off &&
				    !memcmp(g->dict[d].w, nm->w + off, (size_t)g->dict[d].len)) {
					g_put16(pkt + n, 0xc000 | (unsigned)g->dict[d].off);
					return n + 2;
				}
		}
		if (g->nd < (int)ARRAY_SIZE(g->dict) && n < 0x3fff) {
			g->dict[g->nd].len = nm->len - off;
			memcpy(g->dict[g->nd].w, nm->w + off, (size_t)(nm->len - off));
			g->dict[g->nd++].off = n;
		}
		memcpy(pkt + n, nm->w + off, 1u + nm->w[off]);
		n += 1u + nm->w[off];
		off += 1 + nm->w[off];
	}
	pkt[n++] = 0;
	return n;
}

static void g_rec(struct gen *g, int sec, const struct gname *owner, uint16_t type)
{
	struct grr *r = &g->r[g->n++];
	uint8_t *p = r->post;

	memset(r, 0, sizeof(*r));
	r->sec = sec;
	r->owner = *owner;
	if (rnd() % 3 == 0)
		g_case(&r->owner);
	r->owner_q = owner->len == g->q.len && !memcmp(owner->w, g->q.w, (size_t)g->q.len) &&
		     rnd() % 2;
	r->type = type;
	r->cls = 1;
	r->ttl = (uint32_t)(rnd() & 0x7fffffff);
	r->leaf = true;
	switch (type) {
	case DNS_T_A:
		for (int i = 0; i < 4; i++)
			p[i] = (uint8_t)rnd();
		r->npost = 4;
		break;
	case DNS_T_AAAA:
		for (int i = 0; i < 16; i++)
			p[i] = (uint8_t)rnd();
		r->npost = 16;
		break;
	case DNS_T_NS:
	case DNS_T_PTR:
	case DNS_T_CNAME:
		g_name(&r->nm[0], NULL, 255, rnd() % 4 == 0);
		r->nnm = 1;
		break;
	case DNS_T_MX:
		g_put16(r->pre, (unsigned)rnd());
		r->npre = 2;
		g_name(&r->nm[0], NULL, 255, false);
		r->nnm = 1;
		break;
	case DNS_T_SRV:
		for (int i = 0; i < 6; i++)
			r->pre[i] = (uint8_t)rnd();
		r->npre = 6;
		g_name(&r->nm[0], NULL, 255, false);
		r->nnm = 1;
		break;
	case DNS_T_SOA:
		g_name(&r->nm[0], NULL, 255, false);
		g_name(&r->nm[1], NULL, 255, rnd() % 4 == 0);
		r->nnm = 2;
		for (int i = 0; i < 20; i++)
			p[i] = (uint8_t)rnd();
		r->npost = 20;
		break;
	case DNS_T_TXT:
	case DNS_T_HINFO: {
		int ns = type == DNS_T_HINFO ? 2 : 1 + (int)(rnd() % 3), o = 0;

		for (int s = 0; s < ns; s++) {
			int l = (int)(rnd() % (rnd() % 8 ? 20 : 200));

			p[o++] = (uint8_t)l;
			for (int i = 0; i < l; i++)
				p[o++] = (uint8_t)(rnd() % 3 ? 0x20 + rnd() % 95 : rnd());
		}
		r->npost = o;
		break;
	}
	case DNS_T_CAA: {
		int tl = 1 + (int)(rnd() % 10), vl = (int)(rnd() % 30);

		p[0] = (uint8_t)rnd();
		p[1] = (uint8_t)tl;
		g_label(p + 2, tl, true);
		for (int i = 0; i < vl; i++)
			p[2 + tl + i] = (uint8_t)rnd();
		r->npost = 2 + tl + vl;
		break;
	}
	default: {	/* opaque (RFC 3597) */
		int l = (int)(rnd() % 40);

		for (int i = 0; i < l; i++)
			p[i] = (uint8_t)rnd();
		r->npost = l;
	}
	}
}

/* serialize; @fwd >= 0: owner of record @fwd becomes a bad pointer */
static size_t g_write(struct gen *g, uint8_t *pkt, int fwd, unsigned badptr)
{
	size_t n = 12;
	unsigned cnt[3] = { 0 };

	g->nd = 0;
	g_put16(pkt, 0x4242);
	g_put16(pkt + 2, g->flags);
	g_put16(pkt + 4, 1);
	memcpy(pkt + n, g->q.w, (size_t)g->q.len);
	{
		/* the question's suffixes are compression targets too */
		int off = 0;

		while (g->q.w[off] && g->nd < (int)ARRAY_SIZE(g->dict)) {
			g->dict[g->nd].len = g->q.len - off;
			memcpy(g->dict[g->nd].w, g->q.w + off, (size_t)(g->q.len - off));
			g->dict[g->nd++].off = n + (size_t)off;
			off += 1 + g->q.w[off];
		}
	}
	n += (size_t)g->q.len;
	g_put16(pkt + n, g->qtype);
	g_put16(pkt + n + 2, 1);
	n += 4;
	for (int s = 0; s < 3; s++)
		for (int i = 0; i < g->n; i++) {
			struct grr *r = &g->r[i];
			size_t rdl_at, own = n;

			if (r->sec != s)
				continue;
			cnt[s]++;
			if (r->type == DNS_T_OPT && r->owner.len == 1)
				pkt[n++] = 0;
			else if (r->owner_q)
				g_put16(pkt + n, 0xc00c), n += 2;
			else
				n = g_write_name(g, pkt, n, &r->owner, rnd() % 2);
			g_put16(pkt + n, r->type);
			g_put16(pkt + n + 2, r->cls);
			g_put16(pkt + n + 4, r->ttl >> 16);
			g_put16(pkt + n + 6, r->ttl & 0xffff);
			rdl_at = n + 8;
			n += 10;
			memcpy(pkt + n, r->pre, (size_t)r->npre);
			n += (size_t)r->npre;
			for (int k = 0; k < r->nnm; k++)
				n = g_write_name(g, pkt, n, &r->nm[k],
						 r->type != DNS_T_SRV || rnd() % 4 == 0);
			memcpy(pkt + n, r->post, (size_t)r->npost);
			n += (size_t)r->npost;
			g_put16(pkt + rdl_at, (unsigned)(n - rdl_at - 2));
			if (i == fwd) {
				/* owner replaced by a 2-byte pointer: shift the rest */
				size_t olen = rdl_at - 8 - own;

				memmove(pkt + own + 2, pkt + own + olen, n - own - olen);
				n -= olen - 2;
				g_put16(pkt + own, 0xc000 | (badptr ? badptr : (unsigned)(own + 4)));
			}
		}
	g_put16(pkt + 6, cnt[0]);
	g_put16(pkt + 8, cnt[1]);
	g_put16(pkt + 10, cnt[2]);
	return n;
}

/* check every kept record against the generated one, and its text */
static void g_verify(const struct gen *g, const struct dns_msg *m, const int *map)
{
	static char txt[70000];

	for (unsigned i = 0; i < m->nrr; i++) {
		const struct dns_rr *rr = &m->rr[i];
		const struct grr *r = &g->r[map[i]];
		uint8_t w[WIRE_BUF], b[700];
		int l, cnt;
		char *sp;

		if (rr->type != r->type || rr->cls != r->cls)
			fail("gen: record order or type");
		if (rr->ttl != (r->ttl & 0x80000000u ? 0 : r->ttl))
			fail("gen: TTL");
		l = dns_name_expand(m->buf, m->len, rr->name_off, w);
		if (l != r->owner.len || memcmp(w, r->owner.w, (size_t)l)) {
			if (!(r->owner_q && l == g->q.len && !memcmp(w, g->q.w, (size_t)l)))
				fail("gen: owner differs");
		}
		if (dns_wire_to_text(w, txt, sizeof(txt)) < 0 ||
		    text_wire(txt, strlen(txt), b) != l || memcmp(b, w, (size_t)l))
			fail("gen: owner text does not round-trip");
		l = dns_rdata_text(m, rr, txt, sizeof(txt));
		if (l < 0)
			fail("gen: rdata text overflow");
		for (int k = 0; k < l; k++)
			if ((uint8_t)txt[k] < 0x20 || (uint8_t)txt[k] >= 0x7f)
				fail("gen: unescaped byte in rdata text");
		sp = strrchr(txt, ' ');
		switch (rr->type) {
		case DNS_T_A: {
			char ref[20];

			snprintf(ref, sizeof(ref), "%u.%u.%u.%u", r->post[0], r->post[1],
				 r->post[2], r->post[3]);
			if (strcmp(ref, txt))
				fail("gen: A text");
			break;
		}
		case DNS_T_NS:
		case DNS_T_PTR:
		case DNS_T_CNAME:
		case DNS_T_MX:
		case DNS_T_SRV:
			sp = rr->type == DNS_T_MX || rr->type == DNS_T_SRV ? sp + 1 : txt;
			if (text_wire(sp, strlen(sp), b) != r->nm[0].len ||
			    memcmp(b, r->nm[0].w, (size_t)r->nm[0].len))
				fail("gen: name in RDATA does not round-trip");
			break;
		case DNS_T_AAAA: {
			uint8_t a6[16];

			if (inet_pton(AF_INET6, txt, a6) != 1 || memcmp(a6, r->post, 16))
				fail("gen: AAAA text");
			break;
		}
		case DNS_T_SOA: {
			char *s1 = strchr(txt, ' ');

			if (!s1 || text_wire(txt, (size_t)(s1 - txt), b) != r->nm[0].len ||
			    memcmp(b, r->nm[0].w, (size_t)r->nm[0].len))
				fail("gen: SOA mname");
			break;
		}
		case DNS_T_TXT:
		case DNS_T_HINFO:
			if (text_strings(txt, (size_t)l, b, &cnt) != r->npost ||
			    memcmp(b, r->post, (size_t)r->npost))
				fail("gen: TXT/HINFO does not round-trip");
			break;
		default:
			if (rr->type == DNS_T_CAA)
				break;
			if (strncmp(txt, "\\# ", 3))
				fail("gen: unknown type not in RFC 3597 form");
			{
				unsigned long dl = strtoul(txt + 3, &sp, 10);

				if (dl != (unsigned long)r->npost)
					fail("gen: RFC 3597 length");
				for (unsigned long k = 0; k < dl; k++) {
					unsigned v;

					if (sscanf(sp + 1 + 2 * k, "%2x", &v) != 1 || v != r->post[k])
						fail("gen: RFC 3597 hex");
				}
			}
		}
	}
}

enum { M_NONE, M_TTL, M_CLASS, M_OUTSIDE, M_DUP, M_OPT2, M_OPTAN, M_OPTOWNER,
       M_RDLEN, M_FWDPTR, M_HDRPTR, M_LONG, M_COUNT, M_COUNT_TC, M_LOOP, M_EXTRC,
       M_TRAIL, M_NMUT };

static const char *const mut_name[M_NMUT] = {
	"none", "ttl-top-bit", "class", "outside-chain", "duplicate", "two-opt",
	"opt-in-answer", "opt-owner", "rdlength", "forward-pointer", "header-pointer",
	"owner>255", "counts", "counts+TC", "cname-loop", "ext-rcode", "trailing",
};
static uint64_t mut_cnt[M_NMUT];

static void t_rfcgen(void)
{
	static struct gen g;
	static uint8_t pkt[DNS_TCP_MAX + WIRE_BUF];
	static struct dns_msg m;
	static const uint16_t leaf_types[] = { DNS_T_A, DNS_T_AAAA, DNS_T_MX, DNS_T_TXT,
					       DNS_T_SRV, DNS_T_CAA, DNS_T_HINFO, DNS_T_PTR,
					       DNS_T_NS, 99, 65280 };
	int mut = rnd() % 4 ? 1 + (int)(rnd() % (M_NMUT - 1)) : M_NONE;
	int map[GMAX], nleaf = 0, leaves[GMAX], fwd = -1, expect_an, r;
	unsigned badptr = 0, ext = 0, rcode = rnd() % 2 ? 0 : 3;
	bool bogus = false, follow;
	size_t n;
	struct gname last;

	g.n = 0;
	g.nchain = 0;
	g_name(&g.q, NULL, 120 + (int)(rnd() % 136), rnd() % 3 == 0);
	if (mut == M_LONG) {
		/* a question of 200..255 octets, so one more label is > 255 */
		int o = 0;

		while (o < 200) {
			int l = MIN(50 + (int)(rnd() % 14), 254 - o - 1);

			if (l < 1)
				break;
			g.q.w[o] = (uint8_t)l;
			g_label(g.q.w + o + 1, l, false);
			o += 1 + l;
		}
		g.q.w[o++] = 0;
		g.q.len = o;
	}
	g.qtype = leaf_types[rnd() % ARRAY_SIZE(leaf_types)];
	if (rnd() % 16 == 0)
		g.qtype = rnd() % 2 ? DNS_T_CNAME : DNS_T_ANY;
	follow = g.qtype != DNS_T_CNAME && g.qtype != DNS_T_ANY;
	g.flags = (uint16_t)(0x8000 | (rnd() % 2 ? DNS_F_AA : 0) | DNS_F_RD | DNS_F_RA | rcode);
	/* chain */
	last = g.q;
	for (int c = 0, nc = follow ? (int)(rnd() % 4) : (int)(rnd() % 2); c < nc; c++) {
		struct gname t;

		g_name(&t, NULL, 100, false);
		if (g_eq(&t, &g.q) || g_eq(&t, &last))
			break;
		for (int k = 0; k < g.nchain; k++)
			if (g_eq(&t, &g.chain[k]))
				goto chain_done;
		g_rec(&g, 0, &last, DNS_T_CNAME);
		g.r[g.n - 1].nm[0] = t;
		g.r[g.n - 1].nnm = 1;
		g.r[g.n - 1].leaf = false;
		g.chain[g.nchain++] = last;
		last = t;
		if (!follow)
			break;
	}
chain_done:
	if (follow || !g.n) {
		for (int k = 0, nk = (int)(rnd() % 6); k < nk; k++) {
			g_rec(&g, 0, &last, rnd() % 2 ? g.qtype :
			      leaf_types[rnd() % ARRAY_SIZE(leaf_types)]);
			if (g_isdup(&g, g.n - 1))
				g.n--;		/* identical by chance */
			else
				leaves[nleaf++] = g.n - 1;
		}
	}
	if (rnd() % 2) {			/* SOA of an enclosing zone */
		struct gname z;

		/* of the last chain name; without chain following (QTYPE
		 * CNAME, ANY) the question's zone */
		g_ancestor(follow ? &last : &g.q, &z);
		g_rec(&g, 1, &z, DNS_T_SOA);
	}
	if (rnd() % 2) {			/* glue-like additional data */
		struct gname a;

		g_name(&a, NULL, 80, false);
		g_rec(&g, 2, &a, DNS_T_A);
	}
	if (rnd() % 2 || mut == M_EXTRC || mut == M_OPT2) {
		struct gname root = { .w = { 0 }, .len = 1 };

		g_rec(&g, 2, &root, DNS_T_OPT);
		g.r[g.n - 1].cls = 1232;
		g.r[g.n - 1].ttl = 0;
		g.r[g.n - 1].npost = 0;
		if (mut == M_EXTRC) {
			ext = 1 + (unsigned)(rnd() % 255);
			g.r[g.n - 1].ttl = ext << 24;
		}
		if (mut == M_OPT2) {
			g.r[g.n] = g.r[g.n - 1];
			g.n++;
			bogus = true;
		}
		if (mut == M_OPTOWNER) {
			g_name(&g.r[g.n - 1].owner, NULL, 40, false);
			bogus = true;
		}
	}
	expect_an = 0;
	for (int i = 0; i < g.n; i++)
		expect_an += g.r[i].sec == 0;
	switch (mut) {
	case M_TTL:
		for (int i = 0; i < g.n; i++)
			if (g.r[i].type != DNS_T_OPT && rnd() % 2)
				g.r[i].ttl |= 0x80000000u;
		break;
	case M_CLASS:
	case M_OUTSIDE:
		if (!nleaf)
			break;
		{
			struct grr *x = &g.r[leaves[rnd() % (uint64_t)nleaf]];

			if (mut == M_CLASS) {
				x->cls = 3 + (uint16_t)(rnd() % 252);
			} else {
				struct gname tld = { .w = "\3zzz", .len = 5 };

				g_name(&x->owner, &tld, 100, false);
				x->owner_q = false;
			}
			x->drop = true;
			expect_an--;
			if (!expect_an)
				bogus = true;
		}
		break;
	case M_DUP:
		for (int k = 0; k < nleaf; k++) {
			struct grr *x = &g.r[leaves[k]];

			if (x->nnm == 0 && g.n < GMAX) {
				g.r[g.n] = *x;
				g.r[g.n].drop = true;	/* the copy is dropped */
				g.r[g.n].owner_q = false;
				g.r[g.n].owner = x->owner;
				g.n++;
				break;
			}
		}
		break;
	case M_OPTAN: {
		struct gname root = { .w = { 0 }, .len = 1 };

		g_rec(&g, 0, &root, DNS_T_OPT);
		g.r[g.n - 1].npost = 0;
		bogus = true;
		break;
	}
	case M_RDLEN:
		if (!nleaf)
			break;
		{
			struct grr *x = &g.r[leaves[rnd() % (uint64_t)nleaf]];

			switch (x->type) {
			case DNS_T_A: case DNS_T_AAAA:
				x->npost += rnd() % 2 ? 1 : -1;
				break;
			case DNS_T_NS: case DNS_T_PTR: case DNS_T_MX: case DNS_T_SRV:
				x->post[x->npost++] = (uint8_t)rnd();	/* trailing byte */
				break;
			case DNS_T_TXT:
				/* a last string that claims more than is there
				 * (setting the first length to npost wraps at 256) */
				x->post[x->npost++] = (uint8_t)(1 + rnd() % 200);
				break;
			case DNS_T_HINFO:
				x->npost = 1 + x->post[0];		/* one string */
				break;
			case DNS_T_CAA:
				x->post[1] = 0;				/* empty tag */
				break;
			default:
				goto no_rdlen;
			}
			if (x->type == g.qtype) {
				bogus = true;	/* the answer itself is broken */
			} else {
				/* a broken record of a type not asked for is
				 * only left out (filter() in src/dns.c) */
				x->drop = true;
				expect_an--;
				if (!expect_an)
					bogus = true;
			}
		no_rdlen:
			break;
		}
	case M_FWDPTR:
	case M_HDRPTR:
		if (expect_an) {
			do
				fwd = (int)(rnd() % (uint64_t)g.n);
			while (g.r[fwd].sec != 0);
			badptr = mut == M_HDRPTR ? 1 + (unsigned)(rnd() % 11) : 0;
			bogus = true;
		}
		break;
	case M_LOOP:
		if (follow && g.nchain && g.n < GMAX) {
			g_rec(&g, 0, &last, DNS_T_CNAME);
			g.r[g.n - 1].nm[0] = g.q;
			g.r[g.n - 1].nnm = 1;
			g.r[g.n - 1].leaf = false;
			/* any data records at @last stay: they are on the chain */
			expect_an++;
		}
		break;
	default:
		break;
	}
	n = g_write(&g, pkt, fwd, badptr);
	if (mut == M_LONG) {
		/* an extra answer: one 63-octet label + pointer to the question */
		uint8_t *p = pkt + n;

		p[0] = 63;
		memset(p + 1, 'L', 63);
		g_put16(p + 64, 0xc00c);
		g_put16(p + 66, 1); g_put16(p + 68, 1); g_put16(p + 70, 0);
		g_put16(p + 72, 1); g_put16(p + 74, 4); memset(p + 76, 7, 4);
		n += 80;
		/* append into the additional section: valid framing, bad name */
		g_put16(pkt + 10, (unsigned)((pkt[10] << 8 | pkt[11]) + 1));
		bogus = 64 + g.q.len > 255;
	}
	if (mut == M_COUNT || mut == M_COUNT_TC) {
		/* with TC only the last section may grow: a larger ANCOUNT
		 * moves the section borders, the OPT lands in the answers and
		 * the reply is rightly bogus */
		int s = mut == M_COUNT_TC ? 2 : (int)(rnd() % 3);

		g_put16(pkt + 6 + 2 * s, (unsigned)((pkt[6 + 2 * s] << 8 | pkt[7 + 2 * s]) +
						    1 + rnd() % 50));
		if (mut == M_COUNT_TC)
			pkt[2] |= DNS_F_TC >> 8;
		else
			bogus = true;
	}
	if (mut == M_TRAIL)
		for (int k = (int)(rnd() % 30); k-- > 0; )
			pkt[n++] = (uint8_t)rnd();
	mut_cnt[mut]++;
	r = dns_parse(&m, pkt, n);
	if (bogus) {
		if (r == 0) {
			fprintf(stderr, "fuzz: rule '%s', qtype %u\n", mut_name[mut], g.qtype);
			for (int i = 0; i < g.n; i++)
				fprintf(stderr, "  rec %d sec %d type %u rdata %d+%d names %d\n", i,
					g.r[i].sec, g.r[i].type, g.r[i].npre, g.r[i].npost,
					g.r[i].nnm);
			fail("gen: broken reply accepted");
		}
		return;
	}
	if (r) {
		fprintf(stderr, "fuzz: rule '%s', %d records\n", mut_name[mut], g.n);
		fail("gen: valid reply rejected");
	}
	if (mut == M_COUNT_TC)
		return;		/* parsing stopped early: only memory safety counts */
	/* map kept records back: AN in order, then NS, skipped ones out */
	{
		int k = 0;

		for (int s = 0; s < 2; s++)
			for (int i = 0; i < g.n; i++) {
				const struct grr *x = &g.r[i];

				if (x->sec != s || x->type == DNS_T_OPT)
					continue;
				if (x->drop)
					continue;
				if (k < DNS_MAX_RR)
					map[k] = i;
				k++;
			}
		if (k != m.nrr || (unsigned)expect_an != m.nan) {
			fprintf(stderr, "fuzz: rule '%s': kept %u of %d, answers %u of %d, "
				"qtype %u, chain %d\n", mut_name[mut], m.nrr, k, m.nan,
				expect_an, g.qtype, g.nchain);
			fail("gen: wrong records kept");
		}
	}
	if (mut == M_LOOP && g.nchain && follow && !m.cname_loop)
		fail("gen: CNAME loop not flagged");
	if (mut != M_LOOP && m.cname_loop)
		fail("gen: loop flagged without a loop");
	if (m.rcode != (ext << 4 | rcode))
		fail("gen: extended RCODE");
	g_verify(&g, &m, map);
}

/* ---------------------------------------------------------------------- */
/* asn sources: chunked decoding, RIPEstat JSON, IRRd, RIPE whois           */
/* ---------------------------------------------------------------------- */

static size_t rand_prefix(char *o)
{
	static const char *const odd[] = { "", "/", "1.2.3.4/33", "-1.0.0.0/8", "1.2.3/24",
					   "300.1.1.1/24", "2001:db8::/32", "0.0.0.0/0",
					   "10.0.0.0/08", "10.0.0.0/ 8", "1.2.3.4/32x" };

	if (rnd() % 4 == 0)
		return (size_t)sprintf(o, "%s", odd[rnd() % ARRAY_SIZE(odd)]);
	return (size_t)sprintf(o, "%u.%u.%u.%u/%u", (unsigned)(rnd() % 256),
			       (unsigned)(rnd() % 256), (unsigned)(rnd() % 256),
			       (unsigned)(rnd() % 256), (unsigned)(rnd() % 34));
}

static void t_asn(void)
{
	static char buf[70000];
	size_t n = 0, cap = sizeof(buf) - 64;
	int kind = (int)(rnd() % 4);
	struct cidr_set s;
	long r;

	if (rnd() % 5 == 0) {
		n = rnd() % 3000;
		for (size_t i = 0; i < n; i++)
			buf[i] = (char)(rnd() % 4 ? 0x20 + rnd() % 95 : rnd());
	} else if (kind == 0) {
		for (int c = 0, nc = (int)(rnd() % 8); c < nc && n < cap - 2000; c++) {
			size_t l = rnd() % 300;

			n += (size_t)sprintf(buf + n, rnd() % 8 ? "%zx\r\n" : "%zX;ext\n",
					     rnd() % 10 ? l : l + rnd() % 100000);
			for (size_t i = 0; i < l; i++)
				buf[n++] = (char)('a' + rnd() % 26);
			if (rnd() % 4)
				n += (size_t)sprintf(buf + n, "\r\n");
		}
		n += (size_t)sprintf(buf + n, rnd() % 4 ? "0\r\n\r\n" : "");
	} else if (kind == 1) {
		n += (size_t)sprintf(buf + n, "{\"data\":{\"prefixes\":[");
		for (int c = 0, nc = (int)(rnd() % 40); c < nc && n < cap - 200; c++) {
			n += (size_t)sprintf(buf + n, "{\"prefix\"%s", rnd() % 8 ? ": \"" : ":\t");
			n += rand_prefix(buf + n);
			n += (size_t)sprintf(buf + n, "%s},", rnd() % 8 ? "\"" : "");
		}
		if (rnd() % 4)
			n += (size_t)sprintf(buf + n, "]}}");
	} else if (kind == 2) {
		n += (size_t)sprintf(buf + n, "%c%u\n", "ACDF"[rnd() % 4], (unsigned)(rnd() % 999));
		for (int c = 0, nc = (int)(rnd() % 40); c < nc && n < cap - 200; c++) {
			n += rand_prefix(buf + n);
			buf[n++] = rnd() % 8 ? ' ' : '\n';
		}
		n += (size_t)sprintf(buf + n, "\nC\n");
	} else {
		for (int c = 0, nc = (int)(rnd() % 40); c < nc && n < cap - 200; c++) {
			n += (size_t)sprintf(buf + n, "%s", rnd() % 4 ? "route:" : "route6: ");
			n += (size_t)sprintf(buf + n, "%.*s", (int)(rnd() % 6), "\t  \t ");
			n += rand_prefix(buf + n);
			n += (size_t)sprintf(buf + n, rnd() % 4 ? "\norigin: AS1\n" : "\r\n");
		}
	}
	if (n && rnd() % 6 == 0)
		n = rnd() % n;				/* cut anywhere */
	for (int k = 0; n && k < (int)(rnd() % 3); k++)
		buf[rnd() % n] = (char)rnd();		/* a few flipped bytes */
	buf[n] = 0;
	cidr_init(&s);
	r = asn_parse_test(kind, buf, n, &s);
	if (kind == 0 && r > (long)n)
		fail("asn: decoded more than the input");
	for (size_t i = 0; i < s.n; i++)
		if (s.r[i].lo > s.r[i].hi)
			fail("asn: range lo > hi");
	cidr_free(&s);
}

/* ---------------------------------------------------------------------- */
/* checkpoint reader                                                      */
/* ---------------------------------------------------------------------- */

/* strict reference: digits only, no sign, no overflow */
static bool ref_num(const char *s, size_t n, int base, uint64_t max, uint64_t *v)
{
	uint64_t x = 0;

	if (!n)
		return false;
	for (size_t i = 0; i < n; i++) {
		int d = s[i] >= '0' && s[i] <= '9' ? s[i] - '0' :
			base == 16 && (s[i] | 0x20) >= 'a' && (s[i] | 0x20) <= 'f' ?
			(s[i] | 0x20) - 'a' + 10 : -1;

		if (d < 0 || x > (max - (uint64_t)d) / (uint64_t)base)
			return false;
		x = x * (uint64_t)base + (uint64_t)d;
	}
	*v = x;
	return true;
}

static void t_ckpt(const char *path)
{
	static const char *const keys[] = { "hash", "pass", "unit", "seed" };
	static const char *const odd[] = { "-1", "+5", "18446744073709551616", "4294967296",
					   "99999999999999999999999", "0x10", " 7", "1e3", "",
					   "00000000000000000000001", "ffffffffffffffff0", "12abc" };
	char text[512], val[4][64];
	size_t n = 0;
	struct ckpt c, ref;
	FILE *f;
	int r;

	n += (size_t)sprintf(text, "%s %s\n", rnd() % 16 ? "dnsfast-checkpoint" : "dnsfast-x",
			     rnd() % 16 ? "1" : "2");
	for (int k = 0; k < 4; k++) {
		uint64_t v = rnd() % 4 == 0 ? rnd() : rnd() % 100000;

		if (k == 1 && rnd() % 2)
			v %= 1000;
		if (rnd() % 5 == 0)
			snprintf(val[k], sizeof(val[k]), "%s", odd[rnd() % ARRAY_SIZE(odd)]);
		else if (k == 0)
			snprintf(val[k], sizeof(val[k]), "%016llx", (unsigned long long)v);
		else
			snprintf(val[k], sizeof(val[k]), "%llu", (unsigned long long)v);
		if (rnd() % 30 == 0)
			continue;			/* a missing line */
		n += (size_t)snprintf(text + n, sizeof(text) - n, "%s %s\n", keys[k], val[k]);
	}
	if (rnd() % 8 == 0)
		for (int k = 0; k < 1 + (int)(rnd() % 4); k++)
			text[rnd() % n] = (char)rnd();
	if (rnd() % 10 == 0)
		n = rnd() % (n + 1);
	f = fopen(path, "w");
	if (!f || fwrite(text, 1, n, f) != n || fclose(f))
		fail("ckpt: write");
	r = ckpt_read(path, &c);
	if (r)
		return;
	/* accepted: it must be exactly what the strict reference reads */
	text[n] = 0;
	{
		char magic[32], hk[8], pk[8], uk[8], sk[8], hv[64], pv[64], uv[64], sv[64];
		int ver;

		if (sscanf(text, "%31s %d %7s %63s %7s %63s %7s %63s %7s %63s", magic, &ver, hk,
			   hv, pk, pv, uk, uv, sk, sv) != 10 ||
		    strcmp(magic, "dnsfast-checkpoint") || ver != 1 || strcmp(hk, "hash") ||
		    strcmp(pk, "pass") || strcmp(uk, "unit") || strcmp(sk, "seed") ||
		    !ref_num(hv, strlen(hv), 16, UINT64_MAX, &ref.cfg_hash) ||
		    !ref_num(uv, strlen(uv), 10, UINT64_MAX, &ref.unit) ||
		    !ref_num(sv, strlen(sv), 10, UINT64_MAX, &ref.seed)) {
			fprintf(stderr, "fuzz: checkpoint accepted:\n%s\n", text);
			fail("ckpt: reader accepted a malformed checkpoint");
		}
		{
			uint64_t pp;

			if (!ref_num(pv, strlen(pv), 10, UINT32_MAX, &pp) || pp != c.pass) {
				fprintf(stderr, "fuzz: checkpoint accepted:\n%s\n", text);
				fail("ckpt: pass out of range or different");
			}
		}
		if (ref.cfg_hash != c.cfg_hash || ref.unit != c.unit || ref.seed != c.seed) {
			fprintf(stderr, "fuzz: checkpoint accepted:\n%s\n", text);
			fail("ckpt: values differ from the text");
		}
	}
	/* and a written checkpoint always reads back */
	if (ckpt_write(path, &c) || ckpt_read(path, &ref) || ref.cfg_hash != c.cfg_hash ||
	    ref.pass != c.pass || ref.unit != c.unit || ref.seed != c.seed)
		fail("ckpt: round trip");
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
static void t_asn_reply(void)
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

/* ---- NS discovery cache --------------------------------------------- */

#define AC_HDR	120	/* sizeof(struct cache_hdr) in authns.c */

static void ac_put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void ac_put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint64_t ac_get64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static void ac_fixsum(uint8_t *b, size_t len)
{
	ac_put64(b + len - 8, fnv1a64(FNV1A64_INIT, b, len - 8));
}

static void t_authns(void)
{
	uint32_t srv[8], setn[6], mem[6 * 32], map[2 * 24];
	struct authns_cache c = { 0 }, d;
	uint64_t nmem = 0;
	uint8_t *img, *b;
	size_t len;

	c.port = (uint16_t)(1 + rnd() % 65535);
	c.set_hash = rnd();
	c.st.n24 = rnd() % 100;
	c.nsrv = rnd() % 9;
	c.nsets = c.nsrv ? rnd() % 7 : 0;
	for (uint64_t i = 0; i < c.nsrv; i++)
		srv[i] = (uint32_t)rnd();
	for (uint64_t i = 0; i < c.nsets; i++) {
		setn[i] = (uint32_t)(1 + rnd() % 32);
		for (uint32_t j = 0; j < setn[i]; j++)
			mem[nmem++] = (uint32_t)(rnd() % c.nsrv);
	}
	c.nmem = nmem;
	c.nmap = rnd() % 25;
	for (uint64_t i = 0; i < c.nmap; i++) {
		uint32_t f = (uint32_t)(rnd() % 3), id = c.nsets ? (uint32_t)(rnd() % (c.nsets + 1)) : 0;

		map[2 * i] = (uint32_t)(rnd() & 0xffffff);
		if (!f && !id)
			f = 1;		/* a plain entry needs a set */
		map[2 * i + 1] = id | (f == 1 ? 0x80000000u : f == 2 ? 0x40000000u : 0);
	}
	c.srv = srv;
	c.setn = setn;
	c.mem = mem;
	c.map = map;
	len = authns_cache_encode(&img, &c);
	if (authns_cache_parse(img, len, &d) || d.port != c.port || d.set_hash != c.set_hash ||
	    d.nsrv != c.nsrv || d.nsets != c.nsets || d.nmem != c.nmem || d.nmap != c.nmap ||
	    d.st.n24 != c.st.n24)
		fail("authns: a valid cache does not parse back");
	for (uint64_t i = 0; i < c.nmap; i++)
		if (authns_get32(d.map, 2 * i) != map[2 * i] ||
		    authns_get32(d.map, 2 * i + 1) != map[2 * i + 1])
			fail("authns: map entries differ after the round trip");
	b = xmalloc(len + 64);
	memcpy(b, img, len);
	switch (rnd() % 8) {
	case 0: {	/* flipped bits: the checksum must catch them */
		int k = 1 + (int)(rnd() % 4), changed = 0;

		for (int i = 0; i < k; i++) {
			size_t at = (size_t)(rnd() % len);
			uint8_t m = (uint8_t)(1u << (rnd() % 8));

			b[at] ^= m;
		}
		changed = memcmp(b, img, len) != 0;
		if (changed && !authns_cache_parse(b, len, &d))
			fail("authns: flipped bits accepted");
		break;
	}
	case 1:		/* cut short */
		if (!authns_cache_parse(b, (size_t)(rnd() % len), &d))
			fail("authns: a cut file accepted");
		break;
	case 2:		/* junk after the end */
		for (int i = 0; i < 64; i++)
			b[len + (size_t)i] = (uint8_t)rnd();
		if (!authns_cache_parse(b, len + 1 + (size_t)(rnd() % 64), &d))
			fail("authns: trailing junk accepted");
		break;
	case 3:		/* one set more than the arrays hold, checksum fixed */
		ac_put64(b + 48, ac_get64(b + 48) + 1);
		ac_fixsum(b, len);
		if (!authns_cache_parse(b, len, &d))
			fail("authns: a wrong set count accepted");
		break;
	case 4:		/* a member out of range, checksum fixed */
		if (c.nmem) {
			uint64_t i = rnd() % c.nmem;

			ac_put32(b + AC_HDR + 4 * (c.nsrv + c.nsets + i),
				 (uint32_t)(c.nsrv + rnd() % 1000));
			ac_fixsum(b, len);
			if (!authns_cache_parse(b, len, &d))
				fail("authns: a member out of range accepted");
		}
		break;
	case 5:		/* a set number out of range or unknown flags, checksum fixed */
		if (c.nmap) {
			uint64_t i = rnd() % c.nmap;
			uint32_t v = rnd() % 2 ? (uint32_t)(c.nsets + 1 + rnd() % 100) | 0x80000000u
					       : 0x20000000u | 1u;

			ac_put32(b + AC_HDR + 4 * (c.nsrv + c.nsets + c.nmem) + 8 * i + 4, v);
			ac_fixsum(b, len);
			if (!authns_cache_parse(b, len, &d))
				fail("authns: a bad map value accepted");
		}
		break;
	case 6:		/* a set of size 0 or > 32, checksum fixed */
		if (c.nsets) {
			ac_put32(b + AC_HDR + 4 * (c.nsrv + rnd() % c.nsets),
				 rnd() % 2 ? 0 : (uint32_t)(33 + rnd() % 1000));
			ac_fixsum(b, len);
			if (!authns_cache_parse(b, len, &d))
				fail("authns: a bad set size accepted");
		}
		break;
	default:	/* random bytes of random length */
		for (size_t i = 0; i < len; i++)
			b[i] = (uint8_t)rnd();
		(void)authns_cache_parse(b, (size_t)(rnd() % (len + 1)), &d);
		break;
	}
	free(b);
	free(img);
}

int main(int argc, char **argv)
{
	double secs = argc > 1 ? atof(argv[1]) : 10;
	uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 0) : (uint64_t)now_ns();
	char *path = g_path;
	int fd = mkstemp(path);
	uint64_t end, cnt[10] = { 0 };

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

		if (t < 22) {
			t_reply();
			cnt[0]++;
		} else if (t < 37) {
			t_rfcgen();
			cnt[5]++;
		} else if (t < 44) {
			t_asn();
			cnt[6]++;
		} else if (t < 48) {
			t_asn_reply();
			cnt[8]++;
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
		} else if (iter % 256 == 127) {
			t_ckpt(path);
			cnt[7]++;
		} else if (iter % 64 == 63) {
			t_authns();
			cnt[9]++;
		}
	}
	unlink(path);
	printf("fuzz: %llu iterations: reply %llu, rfc %llu, asn %llu, asn-reply %llu, ckpt %llu, "
	       "authns %llu, name %llu, cidr %llu, pattern %llu, lines %llu; no failures\n",
	       (unsigned long long)iter, (unsigned long long)cnt[0],
	       (unsigned long long)cnt[5], (unsigned long long)cnt[6],
	       (unsigned long long)cnt[8], (unsigned long long)cnt[7],
	       (unsigned long long)cnt[9],
	       (unsigned long long)cnt[1], (unsigned long long)cnt[2],
	       (unsigned long long)cnt[3], (unsigned long long)cnt[4]);
	printf("fuzz: rfc rules:");
	for (int k = 0; k < M_NMUT; k++)
		printf(" %s %llu", mut_name[k], (unsigned long long)mut_cnt[k]);
	printf("\n");
	return 0;
}
