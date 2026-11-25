// SPDX-License-Identifier: MIT
/*
 * dns.c - DNS wire format encoder/decoder and presentation output.
 */
#include "dns.h"
#include "trace.h"

#include <arpa/inet.h>
#include <strings.h>

/* Packed "length, digit, digit, digit" of every octet, for the PTR builder. */
static void esc_init(void);

static uint32_t oct_wire[256];
/* Packed "digit, digit, digit, 0" plus length in the top byte, for text. */
static uint32_t oct_text[256];

/**
 * dns_init() - build the lookup tables. Call once before anything else.
 */
void dns_init(void)
{
	esc_init();
	for (int i = 0; i < 256; i++) {
		char d[4];
		int n = snprintf(d, sizeof(d), "%d", i);
		uint8_t w[4] = { (uint8_t)n, 0, 0, 0 };
		uint8_t t[4] = { 0, 0, 0, (uint8_t)n };

		memcpy(w + 1, d, (size_t)n);
		memcpy(t, d, (size_t)n);
		memcpy(&oct_wire[i], w, 4);
		memcpy(&oct_text[i], t, 4);
	}
}

/* ---------------------------------------------------------------------- */
/* Type and rcode names                                                   */
/* ---------------------------------------------------------------------- */

static const struct {
	uint16_t type;
	const char *name;
} type_names[] = {
	{ DNS_T_A, "A" }, { DNS_T_NS, "NS" }, { DNS_T_CNAME, "CNAME" },
	{ DNS_T_SOA, "SOA" }, { DNS_T_PTR, "PTR" }, { DNS_T_HINFO, "HINFO" },
	{ DNS_T_MX, "MX" }, { DNS_T_TXT, "TXT" }, { DNS_T_AAAA, "AAAA" },
	{ DNS_T_SRV, "SRV" }, { DNS_T_DNAME, "DNAME" }, { DNS_T_OPT, "OPT" },
	{ DNS_T_RRSIG, "RRSIG" }, { DNS_T_CAA, "CAA" }, { DNS_T_ANY, "ANY" },
};

/**
 * dns_type_name() - mnemonic of @type, or RFC 3597 "TYPEnnn".
 * @type: RR type
 * @buf:  scratch for the generic form
 *
 * Return: static string or @buf.
 */
const char *dns_type_name(uint16_t type, char buf[16])
{
	for (size_t i = 0; i < ARRAY_SIZE(type_names); i++)
		if (type_names[i].type == type)
			return type_names[i].name;
	snprintf(buf, 16, "TYPE%u", type);
	return buf;
}

/**
 * dns_type_parse() - RR type from a mnemonic or "TYPEnnn" (case-insensitive).
 * @s: text
 *
 * Return: type, or -1 if unknown.
 */
int dns_type_parse(const char *s)
{
	for (size_t i = 0; i < ARRAY_SIZE(type_names); i++)
		if (strcasecmp(s, type_names[i].name) == 0)
			return type_names[i].type;
	/* RFC 3597 TYPEnnn: digits only (strtoul took "+1", " 1" and -2^64+1) */
	if (strncasecmp(s, "TYPE", 4) == 0 && s[4]) {
		unsigned long v = 0;

		for (const char *p = s + 4; *p; p++) {
			if (*p < '0' || *p > '9' || v > 65535)
				return -1;
			v = v * 10 + (unsigned long)(*p - '0');
		}
		if (v > 0 && v < 65536)
			return (int)v;
	}
	return -1;
}

const char *dns_rcode_name(int rcode, char buf[16])
{
	static const char *const names[] = {
		"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP",
		"REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH",
		"NOTZONE",
	};

	if (rcode >= 0 && (size_t)rcode < ARRAY_SIZE(names))
		return names[rcode];
	if (rcode == DNS_R_BADVERS)
		return "BADVERS";
	snprintf(buf, 16, "RCODE%u", (unsigned)rcode & 0xfffu);
	return buf;
}

/* ---------------------------------------------------------------------- */
/* Query                                                                  */
/* ---------------------------------------------------------------------- */

static inline void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static inline uint16_t get16(const uint8_t *p)
{
	return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint32_t get32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

/**
 * dns_build_query() - one-question query.
 * @pkt:   DNS_QUERY_MAX bytes
 * @id:    transaction id
 * @qname: wire name
 * @qlen:  its length (1..255)
 * @qtype: RR type
 * @rd:    set Recursion Desired (off for authoritative servers)
 * @edns:  append an OPT record advertising DNS_EDNS_SIZE
 *
 * Return: packet length.
 */
size_t dns_build_query(uint8_t *pkt, uint16_t id, const uint8_t *qname,
		       size_t qlen, uint16_t qtype, bool rd, bool edns)
{
	uint8_t *p = pkt;

	/* RFC 1035 3.1/4.1.2: one uncompressed name of 1..255 octets */
	DBG_ASSERT(qlen >= 1 && qlen <= 255 && qname[qlen - 1] == 0);
	put16(p, id);
	put16(p + 2, rd ? DNS_F_RD : 0);	/* QR=0, OPCODE=QUERY, Z=0 */
	put16(p + 4, 1);
	put16(p + 6, 0);
	put16(p + 8, 0);
	put16(p + 10, edns ? 1 : 0);
	p += DNS_HDR_LEN;
	memcpy(p, qname, qlen);
	p += qlen;
	put16(p, qtype);
	put16(p + 2, 1);
	p += 4;
	if (edns) {
		*p++ = 0;			/* root owner */
		put16(p, DNS_T_OPT);
		put16(p + 2, DNS_EDNS_SIZE);	/* class = UDP payload size */
		memset(p + 4, 0, 6);		/* ext-rcode, version, flags, rdlen */
		p += 10;
	}
	return (size_t)(p - pkt);
}

/* ---------------------------------------------------------------------- */
/* Names                                                                  */
/* ---------------------------------------------------------------------- */

/**
 * dns_name_skip() - offset just past a (possibly compressed) name.
 * @buf: packet
 * @len: packet length
 * @off: start of the name
 *
 * Return: offset, or -1 if the name runs off the packet, uses a reserved
 * label type (0x40, 0x80) or has more than 254 octets before its end.
 */
long dns_name_skip(const uint8_t *buf, size_t len, size_t off)
{
	size_t start = off;

	while (off < len) {
		uint8_t c = buf[off];

		if (c == 0)
			return (long)off + 1;
		if ((c & 0xc0) == 0xc0)
			return off + 2 <= len ? (long)off + 2 : -1;
		if (c & 0xc0)
			return -1;
		off += 1u + c;
		if (off - start > 254)
			return -1;	/* RFC 1035 3.1: 255 octets with the root */
	}
	return -1;
}

/**
 * dns_name_expand() - decompress a name into plain wire format.
 * @buf: packet
 * @len: packet length
 * @off: start of the name
 * @out: WIRE_BUF bytes
 *
 * Every pointer has to land strictly before the previous jump target (or
 * the start), so the walk terminates in at most @len steps even for a
 * hostile packet; the 128-jump cap is just a second fence. A pointer into
 * the 12-byte header is refused: no name can be there (RFC 1035 4.1.4).
 *
 * Return: wire length or -1.
 */
static inline __attribute__((always_inline))
int name_walk(const uint8_t *buf, size_t len, size_t off, uint8_t *out)
{
	size_t o = 0, pos = off, lowest = off;
	int jumps = 0;

	for (;;) {
		uint8_t c;

		if (pos >= len)
			return -1;
		c = buf[pos];
		if (c == 0) {
			if (out)
				out[o] = 0;
			return (int)o + 1;
		}
		if ((c & 0xc0) == 0xc0) {
			size_t p;

			if (pos + 1 >= len)
				return -1;
			p = ((size_t)(c & 0x3f) << 8) | buf[pos + 1];
			if (p >= lowest || p < DNS_HDR_LEN || ++jumps > 128)
				return -1;
			lowest = p;
			pos = p;
			continue;
		}
		if (c & 0xc0)
			return -1;
		if (pos + 1 + c > len || o + 1 + c + 1 > 255)
			return -1;
		if (out) {
			out[o] = c;
			memcpy(out + o + 1, buf + pos + 1, c);
		}
		o += 1u + c;
		pos += 1u + c;
	}
}

int dns_name_expand(const uint8_t *buf, size_t len, size_t off,
		    uint8_t out[WIRE_BUF])
{
	return name_walk(buf, len, off, out);
}

/* dns_name_expand() without the copy: the decompressed length or -1. */
static int name_check(const uint8_t *buf, size_t len, size_t off)
{
	return name_walk(buf, len, off, NULL);
}

/* Small bounded string builder; overflow is sticky and reported once. */
struct sbuf {
	char *p;
	size_t n, cap;
	bool ovf;
};

static inline void sb_putc(struct sbuf *b, char c)
{
	if (b->n + 1 < b->cap)
		b->p[b->n++] = c;
	else
		b->ovf = true;
}

static inline void sb_put(struct sbuf *b, const char *s, size_t n)
{
	if (b->n + n < b->cap) {
		memcpy(b->p + b->n, s, n);
		b->n += n;
	} else {
		b->ovf = true;
	}
}

static void __printf(2, 3) sb_printf(struct sbuf *b, const char *fmt, ...)
{
	va_list ap;
	int r;

	if (b->ovf)
		return;
	va_start(ap, fmt);
	r = vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap);
	va_end(ap);
	if (r < 0 || (size_t)r >= b->cap - b->n)
		b->ovf = true;
	else
		b->n += (size_t)r;
}

static int sb_end(struct sbuf *b)
{
	if (b->ovf || b->cap == 0) {
		if (b->cap)
			b->p[0] = 0;
		return -1;
	}
	b->p[b->n] = 0;
	return (int)b->n;
}

/*
 * RFC 1035 5.1 escaping; whitespace and control bytes become \DDD.
 * esc_tab[c] bit 0: needs escaping in a label, bit 1: inside TXT/CAA
 * strings. Plain runs (the common case: every byte of a hostname) are
 * copied with one memcpy.
 */
static uint8_t esc_tab[256];

static void esc_init(void)
{
	for (int c = 0; c < 256; c++) {
		bool ctl = c < 0x21 || c > 0x7e;

		esc_tab[c] = (uint8_t)((ctl || c == '\\' || c == '"' || c == '.' ||
					c == '(' || c == ')' || c == ';') |
				       (((ctl && c != ' ') || c == '\\' || c == '"') << 1));
	}
}

static void sb_label(struct sbuf *b, const uint8_t *s, size_t n, bool txt)
{
	const uint8_t bit = txt ? 2 : 1;
	size_t i = 0;

	while (i < n) {
		size_t j = i;

		while (j < n && !(esc_tab[s[j]] & bit))
			j++;
		if (j > i)
			sb_put(b, (const char *)s + i, j - i);
		if (j == n)
			break;
		uint8_t c = s[j];

		if (c < 0x21 || c > 0x7e) {
			char e[4] = { '\\', (char)('0' + c / 100),
				      (char)('0' + c / 10 % 10), (char)('0' + c % 10) };

			sb_put(b, e, 4);
		} else {
			char e[2] = { '\\', (char)c };

			sb_put(b, e, 2);
		}
		i = j + 1;
	}
}

static void sb_wire(struct sbuf *b, const uint8_t *w)
{
	if (*w == 0) {
		sb_putc(b, '.');
		return;
	}
	while (*w) {
		sb_label(b, w + 1, *w, false);
		w += 1 + *w;
		if (*w)
			sb_putc(b, '.');
	}
}

/**
 * dns_wire_to_text() - presentation form of an uncompressed wire name.
 * @wire: name
 * @out:  output
 * @cap:  size of @out
 *
 * No trailing dot (except the root, which is "."). Unsafe bytes are
 * escaped, so the result never contains whitespace or control characters
 * and can be printed as one column.
 *
 * Return: length, or -1 if it did not fit.
 */
int dns_wire_to_text(const uint8_t *wire, char *out, size_t cap)
{
	struct sbuf b = { out, 0, cap, false };

	sb_wire(&b, wire);
	return sb_end(&b);
}

/** dns_wire_labels() - number of labels (root = 0). */
size_t dns_wire_labels(const uint8_t *wire)
{
	size_t n = 0;

	while (*wire) {
		wire += 1 + *wire;
		n++;
	}
	return n;
}

/**
 * dns_wire_parent() - the name with its first label removed.
 * @wire: name
 * @len:  in: its length, out: length of the parent
 *
 * Return: pointer into @wire (the root stays the root).
 */
const uint8_t *dns_wire_parent(const uint8_t *wire, size_t *len)
{
	if (*wire == 0)
		return wire;
	*len -= 1u + *wire;
	return wire + 1 + *wire;
}

/**
 * dns_wire_hash() - case-insensitive CRC-32C of a wire name.
 * @wire: name
 * @len:  length
 */
uint32_t dns_wire_hash(const uint8_t *wire, size_t len)
{
	uint8_t tmp[256];

	len = MIN(len, sizeof(tmp));
	for (size_t i = 0; i < len; i++) {
		uint8_t c = wire[i];

		tmp[i] = (uint8_t)(c - 'A') < 26 ? (uint8_t)(c | 0x20) : c;
	}
	return arch->crc32c(0, tmp, len);
}

/* ASCII case-insensitive compare (RFC 4343); length octets are < 'A'. */
static bool ci_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		uint8_t x = a[i], y = b[i];

		if ((uint8_t)(x - 'A') < 26)
			x |= 0x20;
		if ((uint8_t)(y - 'A') < 26)
			y |= 0x20;
		if (x != y)
			return false;
	}
	return true;
}

/**
 * dns_wire_is_sub() - is @name equal to @zone or below it?
 * @name: uncompressed wire name
 * @nlen: its length
 * @zone: uncompressed wire name
 * @zlen: its length
 *
 * Label-wise and case-insensitive (RFC 4343), so "xexample.com" is not
 * under "example.com".
 */
bool dns_wire_is_sub(const uint8_t *name, size_t nlen, const uint8_t *zone,
		     size_t zlen)
{
	size_t off = 0;

	while (off < nlen && nlen - off > zlen && name[off])
		off += 1u + name[off];
	return off <= nlen && nlen - off == zlen && ci_eq(name + off, zone, zlen);
}

/**
 * dns_wire_special() - a name that must not be sent to DNS servers.
 * @wire: uncompressed wire name
 * @len:  its length
 *
 * .onion (RFC 7686 2: resolvers and applications must not look them up,
 * the query alone leaks the address) and .localhost (RFC 6761 6.3: never
 * sent to the configured DNS servers).
 */
bool dns_wire_special(const uint8_t *wire, size_t len)
{
	static const uint8_t onion[] = "\5onion", lh[] = "\11localhost";
	size_t off = 0, last = 0;

	while (off < len && wire[off]) {
		last = off;
		off += 1u + wire[off];
	}
	if (off >= len || off == 0)
		return false;
	return (off - last == 6 && ci_eq(wire + last, onion, 6)) ||
	       (off - last == 10 && ci_eq(wire + last, lh, 10));
}

/* ---------------------------------------------------------------------- */
/* Reply parser                                                           */
/* ---------------------------------------------------------------------- */

/* Name inside RDATA that has to end exactly at @end (RFC 1035 3.3). */
static int rd_name(const struct dns_msg *m, size_t off, size_t end,
		   uint8_t w[WIRE_BUF])
{
	long e = dns_name_skip(m->buf, m->len, off);

	if (e < 0 || (size_t)e != end)
		return -1;
	return dns_name_expand(m->buf, m->len, off, w);
}

/* rd_name() without the copy */
static bool rd_name_ok(const struct dns_msg *m, size_t off, size_t end)
{
	long e = dns_name_skip(m->buf, m->len, off);

	return e >= 0 && (size_t)e == end && name_check(m->buf, m->len, off) > 0;
}

/* <character-string>s filling @n bytes exactly; Return: how many, or -1. */
static int char_strings(const uint8_t *rd, size_t n)
{
	size_t i = 0;
	int k = 0;

	while (i < n) {
		i += 1u + rd[i];
		k++;
	}
	return i == n ? k : -1;
}

/**
 * dns_rdata_check() - is the RDATA of @rr well formed for its type?
 * @m:  message
 * @rr: record (its RDATA is inside the packet)
 *
 * A = 4 and AAAA = 16 octets; NS, CNAME, PTR, DNAME one name; MX 2 octets
 * and a name; SRV 6 octets and a name; SOA two names and 20 octets; TXT
 * one or more character-strings, HINFO exactly two; CAA a flag octet, a
 * tag of at least one octet (RFC 8659 4.1) and a value. Every name must
 * decompress (backward pointers, at most 255 octets) and end exactly at
 * RDLENGTH. Types without a known layout are opaque (RFC 3597) and pass.
 *
 * Return: 0 or -1.
 */
int dns_rdata_check(const struct dns_msg *m, const struct dns_rr *rr)
{
	const uint8_t *rd = m->buf + rr->rd_off;
	size_t n = rr->rdlen, end = (size_t)rr->rd_off + n;

	switch (rr->type) {
	case DNS_T_A:
		return n == 4 ? 0 : -1;
	case DNS_T_AAAA:
		return n == 16 ? 0 : -1;
	case DNS_T_NS:
	case DNS_T_CNAME:
	case DNS_T_PTR:
	case DNS_T_DNAME:
		return n && rd_name_ok(m, rr->rd_off, end) ? 0 : -1;
	case DNS_T_MX:
		return n >= 3 && rd_name_ok(m, rr->rd_off + 2u, end) ? 0 : -1;
	case DNS_T_SRV:
		return n >= 7 && rd_name_ok(m, rr->rd_off + 6u, end) ? 0 : -1;
	case DNS_T_SOA: {
		long e1, e2;

		if (n < 22)
			return -1;
		e1 = dns_name_skip(m->buf, m->len, rr->rd_off);
		if (e1 < 0 || (size_t)e1 + 21 > end ||
		    name_check(m->buf, m->len, rr->rd_off) < 0)
			return -1;
		e2 = dns_name_skip(m->buf, m->len, (size_t)e1);
		if (e2 < 0 || (size_t)e2 + 20 != end ||
		    name_check(m->buf, m->len, (size_t)e1) < 0)
			return -1;
		return 0;
	}
	case DNS_T_TXT:
		return n && char_strings(rd, n) > 0 ? 0 : -1;
	case DNS_T_HINFO:
		return n && char_strings(rd, n) == 2 ? 0 : -1;
	case DNS_T_CAA:
		return n >= 3 && rd[1] >= 1 && 2u + rd[1] <= n ? 0 : -1;
	default:
		return 0;
	}
}

/* Section marks kept in dns_rr.section while filtering. */
#define RR_ISQ	0x20	/* owner is the pointer to the question */
#define RR_KEEP	0x40
#define RR_DROP	0x80
#define RR_SEC	0x0f

struct chain {
	uint8_t w[WIRE_BUF];
	int len;
	uint32_t h;
};

/*
 * Parser scratch. The question name (chain entry 0) is copied and hashed
 * only when something needs it: in the common reply every owner is the
 * pointer 0xc00c and that case is decided without either.
 */
struct pstate {
	struct chain ch[DNS_CHAIN_MAX];
	int nc;
	bool q_ready;
	uint32_t oh[DNS_MAX_RR];	/* owner hash, unless RR_ISQ */
	uint16_t dup[2 * DNS_MAX_RR];	/* duplicate table: rr index + 1 */
	/* drop_dups() masks with 2 * DNS_MAX_RR - 1 */
	_Static_assert((DNS_MAX_RR & (DNS_MAX_RR - 1)) == 0, "DNS_MAX_RR: power of two");
};

static void q_ready(const struct dns_msg *m, struct pstate *ps)
{
	struct chain *c = &ps->ch[0];

	if (ps->q_ready)
		return;
	memcpy(c->w, m->buf + m->q_off, m->q_len);
	c->h = dns_wire_hash(c->w, (size_t)c->len);
	ps->q_ready = true;
}

static uint32_t owner_hash(const struct dns_msg *m, struct pstate *ps, unsigned i)
{
	if (m->rr[i].section & RR_ISQ) {
		q_ready(m, ps);
		return ps->ch[0].h;
	}
	return ps->oh[i];
}

/* Owner of @rr expanded (it was validated by dns_parse). */
static int owner_of(const struct dns_msg *m, const struct dns_rr *rr,
		    uint8_t w[WIRE_BUF])
{
	return dns_name_expand(m->buf, m->len, rr->name_off, w);
}

static bool owner_is_q(const struct dns_rr *rr)
{
	return rr->section & RR_ISQ;
}

/* Index of the chain name equal to the owner of record @i, or -1. */
static int in_chain(const struct dns_msg *m, struct pstate *ps, unsigned i)
{
	const struct dns_rr *rr = &m->rr[i];
	uint8_t w[WIRE_BUF];
	int l = -1;

	if (owner_is_q(rr))
		return 0;
	q_ready(m, ps);
	for (int c = 0; c < ps->nc; c++) {
		if (ps->ch[c].h != ps->oh[i])
			continue;
		if (l < 0)
			l = owner_of(m, rr, w);
		if (l == ps->ch[c].len && ci_eq(w, ps->ch[c].w, (size_t)l))
			return c;
	}
	return -1;
}

/* Is the owner of record @i a strict ancestor (or with @eq, equal) of a
 * chain name? */
static bool above_chain(const struct dns_msg *m, struct pstate *ps,
			unsigned i, bool eq)
{
	uint8_t w[WIRE_BUF];
	int l = owner_of(m, &m->rr[i], w);

	q_ready(m, ps);
	for (int c = 0; c < ps->nc && l > 0; c++)
		if (dns_wire_is_sub(ps->ch[c].w, (size_t)ps->ch[c].len, w, (size_t)l) &&
		    (eq || ps->ch[c].len != l))
			return true;
	return false;
}

static bool same_owner(const struct dns_msg *m, struct pstate *ps,
		       unsigned a, unsigned b)
{
	uint8_t wa[WIRE_BUF], wb[WIRE_BUF];
	int la, lb;

	if (m->rr[a].name_off == m->rr[b].name_off ||
	    (owner_is_q(&m->rr[a]) && owner_is_q(&m->rr[b])))
		return true;
	if (owner_hash(m, ps, a) != owner_hash(m, ps, b))
		return false;
	la = owner_of(m, &m->rr[a], wa);
	lb = owner_of(m, &m->rr[b], wb);
	return la == lb && ci_eq(wa, wb, (size_t)la);
}

/* RFC 2181 5: an RRset has no duplicate records; drop repeats. The key
 * is type + RDATA; owners are compared only when that matches. */
static void drop_dups(struct dns_msg *m, struct pstate *ps)
{
	uint32_t mask = 7;

	while (mask + 1 < 2u * m->nrr)
		mask = mask * 2 + 1;
	memset(ps->dup, 0, (mask + 1) * sizeof(ps->dup[0]));
	for (unsigned i = 0; i < m->nrr; i++) {
		struct dns_rr *rr = &m->rr[i];
		uint32_t h;

		if (rr->section & RR_DROP)
			continue;
		h = arch->crc32c((uint32_t)rr->type << 16 | (rr->section & RR_SEC),
				 m->buf + rr->rd_off, rr->rdlen) & mask;
		for (;; h = (h + 1) & mask) {
			unsigned j;
			const struct dns_rr *o;

			if (!ps->dup[h]) {
				ps->dup[h] = (uint16_t)(i + 1);
				break;
			}
			j = ps->dup[h] - 1u;
			o = &m->rr[j];
			if (o->type == rr->type &&
			    (o->section & RR_SEC) == (rr->section & RR_SEC) &&
			    o->rdlen == rr->rdlen &&
			    !memcmp(m->buf + o->rd_off, m->buf + rr->rd_off, rr->rdlen) &&
			    same_owner(m, ps, i, j)) {
				rr->section |= RR_DROP;
				break;
			}
		}
	}
}

/*
 * Keep only what answers the question:
 *  - class IN records (RFC 1035 3.2.4; the question is IN);
 *  - answers whose owner is on the CNAME chain from the question name
 *    (RFC 1034 4.3.2, RFC 2181 5.4.1): the chain is followed in any record
 *    order, at most DNS_CHAIN_MAX names, and a loop (RFC 1034 3.6.2) is
 *    cut and flagged; DNAME (RFC 6672) and RRSIG records above the chain
 *    stay. For QTYPE CNAME and ANY the chain is not followed (4.3.2 3a);
 *  - authority records whose owner is a chain name or one of its
 *    ancestors (the zone's SOA, a referral's NS: RFC 2308 2, RFC 2181
 *    6.1), not unrelated zones;
 *  - each record once (RFC 2181 5).
 * Every kept record must pass dns_rdata_check(), or the reply is bogus.
 */
static int filter(struct dns_msg *m, struct pstate *ps)
{
	bool follow = m->qtype != DNS_T_CNAME && m->qtype != DNS_T_ANY;
	unsigned k = 0, nan = 0;

	if (m->nrr > 1)
		drop_dups(m, ps);
	for (int pass = 0; pass <= DNS_CHAIN_MAX && ps->nc; pass++) {
		bool grew = false;

		for (unsigned i = 0; i < m->nan; i++) {
			struct dns_rr *rr = &m->rr[i];

			if (rr->section & (RR_KEEP | RR_DROP))
				continue;
			if (in_chain(m, ps, i) >= 0) {
				rr->section |= RR_KEEP;
				if (follow && rr->type == DNS_T_CNAME) {
					struct chain *c = &ps->ch[ps->nc];
					bool seen = false;

					if (ps->nc == DNS_CHAIN_MAX) {
						m->cname_loop = 1;
						continue;
					}
					c->len = rd_name(m, rr->rd_off,
							 (size_t)rr->rd_off + rr->rdlen, c->w);
					if (c->len < 0)
						return -1;
					c->h = dns_wire_hash(c->w, (size_t)c->len);
					q_ready(m, ps);
					for (int j = 0; j < ps->nc && !seen; j++)
						seen = ps->ch[j].h == c->h &&
						       ps->ch[j].len == c->len &&
						       ci_eq(ps->ch[j].w, c->w, (size_t)c->len);
					if (seen) {
						m->cname_loop = 1;
					} else {
						ps->nc++;
						grew = true;
					}
				}
			} else if ((rr->type == DNS_T_DNAME || rr->type == DNS_T_RRSIG) &&
				   above_chain(m, ps, i, false)) {
				rr->section |= RR_KEEP;
			}
		}
		if (!grew)
			break;
	}
	for (unsigned i = m->nan; i < m->nrr && ps->nc; i++) {
		struct dns_rr *rr = &m->rr[i];

		if (!(rr->section & RR_DROP) && above_chain(m, ps, i, true))
			rr->section |= RR_KEEP;
	}
	for (unsigned i = 0; i < m->nrr; i++) {
		struct dns_rr *rr = &m->rr[i];
		bool keep = (rr->section & (RR_KEEP | RR_DROP)) == RR_KEEP;

		rr->section &= RR_SEC;		/* clears RR_ISQ too */
		if (!keep) {
			m->skipped++;
			continue;
		}
		if (dns_rdata_check(m, rr)) {
			/*
			 * A malformed record that carries the answer (QTYPE, or
			 * the chain itself) makes the reply bogus; one of another
			 * type (a stray TXT next to the A asked for, a bad SOA in
			 * authority) is only left out.
			 */
			if (i < m->nan && m->qtype != DNS_T_ANY &&
			    (rr->type == m->qtype || rr->type == DNS_T_CNAME ||
			     rr->type == DNS_T_DNAME))
				return -1;
			m->skipped++;
			continue;
		}
		nan += i < m->nan;
		m->rr[k++] = *rr;
	}
	/* answers that all belong to some other question: not our reply */
	if (m->qdcount == 1 && m->nan && !nan)
		return -1;
	m->nrr = (uint16_t)k;
	m->nan = (uint16_t)nan;
	return 0;
}

/**
 * dns_parse() - parse and validate a reply.
 * @m:   output
 * @buf: packet
 * @len: packet length
 *
 * Bogus (return -1; the caller drops the datagram and the task is retried
 * or times out) when the message breaks the wire format:
 *  - shorter than the header, QDCOUNT > 1, a question name that runs off,
 *    is over 255 octets or is compressed (RFC 1035 4.1.2);
 *  - a record of any section whose owner does not decompress: forward or
 *    looping pointer, pointer into the header, label type 0x40/0x80,
 *    more than 255 octets (RFC 1035 3.1, 4.1.4);
 *  - section counts or RDLENGTH beyond the packet, unless TC is set: a
 *    truncated reply may end anywhere, parsing then stops quietly;
 *  - OPT outside the additional section, more than one OPT, or an OPT
 *    whose owner is not the root (RFC 6891 6.1.1);
 *  - a kept record whose RDATA does not fit its type (dns_rdata_check());
 *  - answers present, but none of them belongs to the question.
 * Records that are well formed but not part of the answer are left out
 * and counted in @skipped (see filter()). A TTL with the top bit set is
 * read as 0 (RFC 2181 8). The OPT's extended RCODE bits are merged into
 * @rcode. Bytes after the last record are ignored.
 *
 * Return: 0, or -1 for a bogus packet.
 */
int dns_parse(struct dns_msg *m, const uint8_t *buf, size_t len)
{
	/* 13 KiB of scratch: per thread, not on the stack (stack-clash
	 * probes on every call cost more than the checks themselves) */
	static __thread struct pstate tls_ps;
	struct pstate *ps = &tls_ps;
	size_t off = DNS_HDR_LEN;
	unsigned total, an, nopt = 0;

	m->buf = buf;
	m->len = len;
	m->nrr = m->nan = m->over = m->skipped = 0;
	m->q_off = m->q_len = m->qtype = m->qclass = 0;
	m->edns = m->edns_version = m->cname_loop = 0;
	m->edns_udp = 0;
	ps->nc = 0;
	if (len < DNS_HDR_LEN)
		return -1;
	m->id = get16(buf);
	m->flags = get16(buf + 2);
	m->rcode = m->flags & 0xf;
	m->qdcount = get16(buf + 4);
	m->ancount = get16(buf + 6);
	m->nscount = get16(buf + 8);
	m->arcount = get16(buf + 10);
	if (m->qdcount > 1)
		return -1;
	ps->q_ready = false;
	if (m->qdcount == 1) {
		long e = dns_name_skip(buf, len, off);

		/* uncompressed: dns_name_skip() stopped on the root octet, and
		 * it already capped the name at 255 octets */
		if (e < 0 || (size_t)e + 4 > len || buf[e - 1] != 0 ||
		    (e >= (long)off + 2 && (buf[e - 2] & 0xc0) == 0xc0 &&
		     name_check(buf, len, off) != e - (long)off))
			return -1;
		ps->ch[0].len = (int)(e - (long)off);
		ps->nc = 1;
		m->q_off = (uint16_t)off;
		m->q_len = (uint16_t)ps->ch[0].len;
		m->qtype = get16(buf + e);
		m->qclass = get16(buf + e + 2);
		off = (size_t)e + 4;
	}
	an = m->ancount;
	total = an + m->nscount + m->arcount;
	for (unsigned i = 0; i < total; i++) {
		long e = dns_name_skip(buf, len, off);
		uint8_t w[WIRE_BUF];
		uint16_t rdlen, type;
		uint32_t oh = 0;
		bool isq;
		size_t rd;
		int l;

		if (e < 0 || (size_t)e + 10 > len)
			goto short_pkt;
		rdlen = get16(buf + e + 8);
		rd = (size_t)e + 10;
		if (rd + rdlen > len)
			goto short_pkt;
		type = get16(buf + e);
		isq = m->qdcount == 1 && e == (long)off + 2 && buf[off] == 0xc0 &&
		      buf[off + 1] == DNS_HDR_LEN;	/* the validated question */
		if (!isq) {
			if (i < an + m->nscount && m->nrr < DNS_MAX_RR) {
				l = dns_name_expand(buf, len, off, w);
				if (l >= 0)
					oh = dns_wire_hash(w, (size_t)l);
			} else {
				l = name_check(buf, len, off);
			}
			if (l < 0)
				return -1;
		}
		if (type == DNS_T_OPT) {
			uint32_t ttl = get32(buf + e + 4);

			if (i < an + m->nscount || nopt++ || buf[off] != 0)
				return -1;
			m->edns = 1;
			m->edns_udp = get16(buf + e + 2);
			m->edns_version = (uint8_t)(ttl >> 16);
			m->rcode = (uint16_t)((ttl >> 24) << 4 | (m->flags & 0xf));
		} else if (i >= an + m->nscount) {
			/* additional data: framing and owner checked, not kept */
		} else if (m->nrr < DNS_MAX_RR) {
			struct dns_rr *rr = &m->rr[m->nrr];
			uint32_t ttl = get32(buf + e + 4);

			ps->oh[m->nrr++] = oh;
			rr->name_off = (uint16_t)off;
			rr->type = type;
			rr->cls = get16(buf + e + 2);
			rr->ttl = ttl & 0x80000000u ? 0 : ttl;	/* RFC 2181 8 */
			rr->rdlen = rdlen;
			rr->rd_off = (uint16_t)rd;
			rr->section = (uint8_t)((i < an ? DNS_S_AN : DNS_S_NS) |
						(isq ? RR_ISQ : 0));
			if (rr->cls != DNS_C_IN)
				rr->section |= RR_DROP;
			if (i < an)
				m->nan++;
		} else {
			m->over++;
		}
		off = rd + rdlen;
	}
	return filter(m, ps);
short_pkt:
	if (!(m->flags & DNS_F_TC))
		return -1;
	return filter(m, ps);
}

/**
 * dns_rdata_text() - presentation form of one record's RDATA.
 * @m:   message
 * @rr:  record
 * @out: output
 * @cap: size of @out
 *
 * Known types are printed as in a zone file; anything else (or a record
 * whose RDATA does not parse, which dns_parse() does not let through)
 * uses the RFC 3597 "\# len hex" form, so no data is silently dropped.
 *
 * Return: length, or -1 on overflow.
 */
int dns_rdata_text(const struct dns_msg *m, const struct dns_rr *rr,
		   char *out, size_t cap)
{
	struct sbuf b = { out, 0, cap, false };
	const uint8_t *rd = m->buf + rr->rd_off;
	size_t n = rr->rdlen, end = (size_t)rr->rd_off + n;
	uint8_t w[WIRE_BUF], w2[WIRE_BUF];
	char tmp[64];
	int l;

	switch (rr->type) {
	case DNS_T_A:
		if (n != 4)
			break;
		sb_printf(&b, "%u.%u.%u.%u", rd[0], rd[1], rd[2], rd[3]);
		return sb_end(&b);
	case DNS_T_AAAA:
		if (n != 16 || !inet_ntop(AF_INET6, rd, tmp, sizeof(tmp)))
			break;
		sb_put(&b, tmp, strlen(tmp));
		return sb_end(&b);
	case DNS_T_NS:
	case DNS_T_CNAME:
	case DNS_T_PTR:
	case DNS_T_DNAME:
		if (rd_name(m, rr->rd_off, end, w) < 0)
			break;
		sb_wire(&b, w);
		return sb_end(&b);
	case DNS_T_MX:
		if (n < 3 || rd_name(m, rr->rd_off + 2u, end, w) < 0)
			break;
		sb_printf(&b, "%u ", get16(rd));
		sb_wire(&b, w);
		return sb_end(&b);
	case DNS_T_SRV:
		if (n < 7 || rd_name(m, rr->rd_off + 6u, end, w) < 0)
			break;
		sb_printf(&b, "%u %u %u ", get16(rd), get16(rd + 2), get16(rd + 4));
		sb_wire(&b, w);
		return sb_end(&b);
	case DNS_T_SOA: {
		long e1, e2;

		if (dns_rdata_check(m, rr))
			break;
		e1 = dns_name_skip(m->buf, m->len, rr->rd_off);
		e2 = dns_name_skip(m->buf, m->len, (size_t)e1);
		if (dns_name_expand(m->buf, m->len, rr->rd_off, w) < 0 ||
		    dns_name_expand(m->buf, m->len, (size_t)e1, w2) < 0)
			break;
		sb_wire(&b, w);
		sb_putc(&b, ' ');
		sb_wire(&b, w2);
		rd = m->buf + e2;
		sb_printf(&b, " %u %u %u %u %u", get32(rd), get32(rd + 4),
			  get32(rd + 8), get32(rd + 12), get32(rd + 16));
		return sb_end(&b);
	}
	case DNS_T_TXT:
	case DNS_T_HINFO: {
		size_t i = 0;
		bool first = true;

		if (dns_rdata_check(m, rr))
			break;
		while (i < n) {
			size_t sl = rd[i];

			if (i + 1 + sl > n)
				goto generic;
			if (!first)
				sb_putc(&b, ' ');
			sb_putc(&b, '"');
			sb_label(&b, rd + i + 1, sl, true);
			sb_putc(&b, '"');
			first = false;
			i += 1 + sl;
		}
		return sb_end(&b);
	}
	case DNS_T_CAA: {
		size_t tl;

		if (dns_rdata_check(m, rr))
			break;
		tl = rd[1];
		sb_printf(&b, "%u ", rd[0]);
		sb_label(&b, rd + 2, tl, false);
		sb_put(&b, " \"", 2);
		sb_label(&b, rd + 2 + tl, n - 2 - tl, true);
		sb_putc(&b, '"');
		return sb_end(&b);
	}
	default:
		break;
	}
generic:
	b.n = 0;
	b.ovf = false;
	sb_printf(&b, "\\# %zu", n);
	if (n)
		sb_putc(&b, ' ');
	for (size_t i = 0; i < n; i++)
		sb_printf(&b, "%02x", rd[i]);
	l = sb_end(&b);
	return l;
}

/**
 * dns_rdata_key() - hash identifying a record's value, case-insensitive.
 * @m:  message
 * @rr: record
 *
 * Used by the wildcard filter: two answers "look the same" when type and
 * key match. A value whose text does not fit the 1 KiB scratch (large
 * TXT) is keyed on its raw RDATA instead, so different values never share
 * the key of the empty text.
 */
uint32_t dns_rdata_key(const struct dns_msg *m, const struct dns_rr *rr)
{
	char txt[1024];
	int n = dns_rdata_text(m, rr, txt, sizeof(txt));
	uint32_t h;

	if (n < 0) {
		h = arch->crc32c(0x5a5a5a5au, &rr->type, sizeof(rr->type));
		return arch->crc32c(h, m->buf + rr->rd_off, rr->rdlen);
	}
	for (int i = 0; i < n; i++)
		if ((uint8_t)(txt[i] - 'A') < 26)
			txt[i] |= 0x20;
	h = arch->crc32c(0, &rr->type, sizeof(rr->type));
	return arch->crc32c(h, txt, (size_t)n);
}

/* ---------------------------------------------------------------------- */
/* IPv4                                                                   */
/* ---------------------------------------------------------------------- */

/**
 * ip4_parse() - strict dotted-quad parser (no octal, no shorthand).
 * @s:   text
 * @len: length
 * @ip:  out: address in host byte order
 *
 * Return: 0 or -1.
 */
int ip4_parse(const char *s, size_t len, uint32_t *ip)
{
	uint32_t v = 0;
	size_t i = 0;

	for (int part = 0; part < 4; part++) {
		unsigned oct = 0, digits = 0;

		while (i < len && s[i] >= '0' && s[i] <= '9') {
			if (digits && oct == 0)
				return -1;	/* leading zero */
			oct = oct * 10 + (unsigned)(s[i] - '0');
			if (++digits > 3 || oct > 255)
				return -1;
			i++;
		}
		if (!digits)
			return -1;
		v = (v << 8) | oct;
		if (part < 3) {
			if (i >= len || s[i] != '.')
				return -1;
			i++;
		}
	}
	if (i != len)
		return -1;
	*ip = v;
	return 0;
}

/**
 * ip4_text() - dotted quad.
 * @ip:  host byte order
 * @out: 16 bytes
 *
 * Table driven: each octet is one 32-bit load and one unaligned store.
 *
 * Return: length.
 */
int ip4_text(uint32_t ip, char out[16])
{
	char tmp[20];
	char *p = tmp;

	for (int sh = 24; sh >= 0; sh -= 8) {
		uint32_t t = oct_text[(ip >> sh) & 0xff];

		memcpy(p, &t, 4);
		p += t >> 24;
		*p++ = '.';
	}
	p--;
	*p = 0;
	memcpy(out, tmp, (size_t)(p - tmp) + 1);
	return (int)(p - tmp);
}

static const uint8_t in_addr_arpa[14] = "\7in-addr\4arpa";	/* + final 0 */

/**
 * ip4_ptr_wire() - d.c.b.a.in-addr.arpa in wire format, branch free.
 * @ip:  host byte order
 * @out: at least 34 bytes
 *
 * Return: wire length.
 */
int ip4_ptr_wire(uint32_t ip, uint8_t *out)
{
	uint8_t *p = out;

	for (int sh = 0; sh < 32; sh += 8) {
		uint32_t w = oct_wire[(ip >> sh) & 0xff];

		memcpy(p, &w, 4);
		p += (w & 0xff) + 1;
	}
	memcpy(p, in_addr_arpa, sizeof(in_addr_arpa));	/* includes the root 0 */
	p += sizeof(in_addr_arpa);
	return (int)(p - out);
}

/**
 * ip4_zone24_wire() - c.b.a.in-addr.arpa, the reverse zone of the /24.
 * @ip:  any address of the /24, host byte order
 * @out: at least 30 bytes
 *
 * Return: wire length.
 */
int ip4_zone24_wire(uint32_t ip, uint8_t *out)
{
	uint8_t *p = out;

	for (int sh = 8; sh < 32; sh += 8) {
		uint32_t w = oct_wire[(ip >> sh) & 0xff];

		memcpy(p, &w, 4);
		p += (w & 0xff) + 1;
	}
	memcpy(p, in_addr_arpa, sizeof(in_addr_arpa));
	p += sizeof(in_addr_arpa);
	return (int)(p - out);
}
