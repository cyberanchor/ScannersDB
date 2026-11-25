// SPDX-License-Identifier: MIT
/*
 * dns.c - DNS wire format encoder/decoder and presentation output.
 */
#include "dns.h"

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
	{ DNS_T_SOA, "SOA" }, { DNS_T_PTR, "PTR" }, { DNS_T_MX, "MX" },
	{ DNS_T_TXT, "TXT" }, { DNS_T_AAAA, "AAAA" }, { DNS_T_SRV, "SRV" },
	{ DNS_T_DNAME, "DNAME" }, { DNS_T_OPT, "OPT" }, { DNS_T_CAA, "CAA" },
	{ DNS_T_ANY, "ANY" },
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
	if (strncasecmp(s, "TYPE", 4) == 0 && s[4]) {
		char *end;
		unsigned long v = strtoul(s + 4, &end, 10);

		if (!*end && v > 0 && v < 65536)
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

	put16(p, id);
	put16(p + 2, rd ? DNS_F_RD : 0);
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
 * Return: offset, or -1 if the name runs off the packet or uses a reserved
 * label type.
 */
long dns_name_skip(const uint8_t *buf, size_t len, size_t off)
{
	while (off < len) {
		uint8_t c = buf[off];

		if (c == 0)
			return (long)off + 1;
		if ((c & 0xc0) == 0xc0)
			return off + 2 <= len ? (long)off + 2 : -1;
		if (c & 0xc0)
			return -1;
		off += 1u + c;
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
 * hostile packet; the 128-jump cap is just a second fence.
 *
 * Return: wire length or -1.
 */
int dns_name_expand(const uint8_t *buf, size_t len, size_t off,
		    uint8_t out[WIRE_BUF])
{
	size_t o = 0, pos = off, lowest = off;
	int jumps = 0;

	for (;;) {
		uint8_t c;

		if (pos >= len)
			return -1;
		c = buf[pos];
		if (c == 0) {
			out[o++] = 0;
			return (int)o;
		}
		if ((c & 0xc0) == 0xc0) {
			size_t p;

			if (pos + 1 >= len)
				return -1;
			p = ((size_t)(c & 0x3f) << 8) | buf[pos + 1];
			if (p >= lowest || ++jumps > 128)
				return -1;
			lowest = p;
			pos = p;
			continue;
		}
		if (c & 0xc0)
			return -1;
		if (pos + 1 + c > len || o + 1 + c + 1 > 255)
			return -1;
		out[o++] = c;
		memcpy(out + o, buf + pos + 1, c);
		o += c;
		pos += 1u + c;
	}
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

/* ---------------------------------------------------------------------- */
/* Reply parser                                                           */
/* ---------------------------------------------------------------------- */

/**
 * dns_parse() - parse header, question, answer and authority sections.
 * @m:   output
 * @buf: packet
 * @len: packet length
 *
 * The additional section is not walked. When TC is set, parsing stops
 * quietly at the first record that does not fit, because a truncated
 * reply is allowed to end mid-section.
 *
 * Return: 0, or -1 for a malformed packet.
 */
int dns_parse(struct dns_msg *m, const uint8_t *buf, size_t len)
{
	size_t off = DNS_HDR_LEN;
	unsigned total;

	m->buf = buf;
	m->len = len;
	m->nrr = m->nan = m->over = 0;
	m->q_off = m->q_len = m->qtype = m->qclass = 0;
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
	if (m->qdcount == 1) {
		long e = dns_name_skip(buf, len, off);

		if (e < 0 || (size_t)e + 4 > len)
			return -1;
		m->q_off = (uint16_t)off;
		m->q_len = (uint16_t)(e - (long)off);
		m->qtype = get16(buf + e);
		m->qclass = get16(buf + e + 2);
		off = (size_t)e + 4;
	}
	total = (unsigned)m->ancount + m->nscount;
	for (unsigned i = 0; i < total; i++) {
		long e = dns_name_skip(buf, len, off);
		size_t rd;
		uint16_t rdlen;

		if (e < 0 || (size_t)e + 10 > len)
			goto short_pkt;
		rdlen = get16(buf + e + 8);
		rd = (size_t)e + 10;
		if (rd + rdlen > len)
			goto short_pkt;
		if (m->nrr < DNS_MAX_RR) {
			struct dns_rr *rr = &m->rr[m->nrr++];

			rr->name_off = (uint16_t)off;
			rr->type = get16(buf + e);
			rr->cls = get16(buf + e + 2);
			rr->ttl = get32(buf + e + 4);
			rr->rdlen = rdlen;
			rr->rd_off = (uint16_t)rd;
			rr->section = i < m->ancount ? DNS_S_AN : DNS_S_NS;
			if (i < m->ancount)
				m->nan++;
		} else {
			m->over++;
		}
		off = rd + rdlen;
	}
	return 0;
short_pkt:
	return (m->flags & DNS_F_TC) ? 0 : -1;
}

/* Name inside RDATA: decompress and make sure it ends inside the RDATA. */
static int rd_name(const struct dns_msg *m, size_t off, size_t end,
		   uint8_t w[WIRE_BUF])
{
	long e = dns_name_skip(m->buf, m->len, off);

	if (e < 0 || (size_t)e > end)
		return -1;
	return dns_name_expand(m->buf, m->len, off, w);
}

/**
 * dns_rdata_text() - presentation form of one record's RDATA.
 * @m:   message
 * @rr:  record
 * @out: output
 * @cap: size of @out
 *
 * Known types are printed as in a zone file; anything else (or a record
 * whose RDATA does not parse) uses the RFC 3597 "\# len hex" form, so no
 * data is ever silently dropped.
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

		e1 = dns_name_skip(m->buf, m->len, rr->rd_off);
		if (e1 < 0 || (size_t)e1 > end)
			break;
		e2 = dns_name_skip(m->buf, m->len, (size_t)e1);
		if (e2 < 0 || (size_t)e2 + 20 != end)
			break;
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
	case DNS_T_TXT: {
		size_t i = 0;
		bool first = true;

		if (n == 0)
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

		if (n < 2)
			break;
		tl = rd[1];
		if (2 + tl > n)
			break;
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
 * key match.
 */
uint32_t dns_rdata_key(const struct dns_msg *m, const struct dns_rr *rr)
{
	char txt[1024];
	int n = dns_rdata_text(m, rr, txt, sizeof(txt));
	uint32_t h;

	if (n < 0)
		n = 0;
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
