/* SPDX-License-Identifier: MIT */
/*
 * dns.h - DNS wire format: query construction, reply parsing, presentation
 *         format output (RFC 1035, 3597, 4343, 6891).
 *
 * The parser never trusts the packet: every offset is bounds checked,
 * compression pointers must point strictly backwards and never into the
 * header (which rules out loops), decoded names are capped at 255 bytes,
 * and RDATA of every type with a defined layout must fill its RDLENGTH
 * exactly. dns_parse() documents which violations make a reply bogus and
 * which only remove a record.
 */
#ifndef DNSFAST_DNS_H
#define DNSFAST_DNS_H

#include "compat.h"
#include "arch.h"

#define DNS_HDR_LEN	12
#define DNS_MAX_RR	1024	/* answer + authority records kept per reply */
#define DNS_EDNS_SIZE	1232	/* DNS flag day 2020 recommendation */
#define DNS_QUERY_MAX	(DNS_HDR_LEN + 255 + 4 + 11)
#define DNS_RX_MAX	4096	/* UDP receive buffer per datagram */
#define DNS_TCP_MAX	65535

#define DNS_F_QR	0x8000
#define DNS_F_OPCODE	0x7800
#define DNS_F_AA	0x0400
#define DNS_F_TC	0x0200
#define DNS_F_RD	0x0100
#define DNS_F_RA	0x0080

enum dns_type {
	DNS_T_A = 1, DNS_T_NS = 2, DNS_T_CNAME = 5, DNS_T_SOA = 6,
	DNS_T_PTR = 12, DNS_T_HINFO = 13, DNS_T_MX = 15, DNS_T_TXT = 16,
	DNS_T_AAAA = 28, DNS_T_SRV = 33, DNS_T_DNAME = 39, DNS_T_OPT = 41,
	DNS_T_RRSIG = 46, DNS_T_CAA = 257, DNS_T_ANY = 255,
};

enum dns_rcode {
	DNS_R_NOERROR = 0, DNS_R_FORMERR = 1, DNS_R_SERVFAIL = 2,
	DNS_R_NXDOMAIN = 3, DNS_R_NOTIMP = 4, DNS_R_REFUSED = 5,
	DNS_R_BADVERS = 16,	/* RFC 6891 6.1.3: extended RCODE from the OPT */
};

#define DNS_C_IN	1
#define DNS_CHAIN_MAX	16	/* names a CNAME chain may visit */

enum dns_section { DNS_S_AN = 1, DNS_S_NS = 2 };

/**
 * struct dns_rr - one parsed resource record (offsets into the packet).
 */
struct dns_rr {
	uint16_t name_off;
	uint16_t type;
	uint16_t cls;
	uint16_t rdlen;
	uint16_t rd_off;
	uint8_t section;
	uint32_t ttl;
};

/**
 * struct dns_msg - parsed reply.
 * @buf:     packet (must stay valid while the message is used)
 * @len:     packet length
 * @q_off:   offset of the question name (12)
 * @q_len:   wire length of the question name as it appears in the packet
 * @rcode:   RCODE, with the 8 extended bits of the OPT above the 4 header
 *           bits (RFC 6891 6.1.3), so BADVERS reads as 16
 * @*count:  section counts as sent; the records actually kept are @nrr
 * @nrr:     records stored in @rr (answer first, then authority); only
 *           class IN records that belong to the question are kept
 * @nan:     how many of them are answers
 * @over:    records past DNS_MAX_RR that were not stored
 * @skipped: records left out: other class, owner outside the CNAME chain
 *           or the question's bailiwick, duplicates (RFC 2181 5)
 * @edns:    the reply carries an OPT record; @edns_version, @edns_udp
 *           are its version and UDP payload size
 * @cname_loop: the CNAME chain comes back to a name (RFC 1034 3.6.2) or
 *           is longer than DNS_CHAIN_MAX; it was cut there
 */
struct dns_msg {
	const uint8_t *buf;
	size_t len;
	uint16_t id, flags;
	uint16_t rcode;
	uint16_t qdcount, ancount, nscount, arcount;
	uint16_t q_off, q_len, qtype, qclass;
	uint16_t nrr, nan, over, skipped;
	uint16_t edns_udp;
	uint8_t edns, edns_version, cname_loop;
	struct dns_rr rr[DNS_MAX_RR];
};

void dns_init(void);

const char *dns_type_name(uint16_t type, char buf[16]);
int dns_type_parse(const char *s);
const char *dns_rcode_name(int rcode, char buf[16]);

size_t dns_build_query(uint8_t *pkt, uint16_t id, const uint8_t *qname,
		       size_t qlen, uint16_t qtype, bool rd, bool edns);

int dns_parse(struct dns_msg *m, const uint8_t *buf, size_t len);
int dns_rdata_check(const struct dns_msg *m, const struct dns_rr *rr);
bool dns_wire_is_sub(const uint8_t *name, size_t nlen, const uint8_t *zone,
		     size_t zlen);
bool dns_wire_special(const uint8_t *wire, size_t len);
long dns_name_skip(const uint8_t *buf, size_t len, size_t off);
int dns_name_expand(const uint8_t *buf, size_t len, size_t off,
		    uint8_t out[WIRE_BUF]);
int dns_wire_to_text(const uint8_t *wire, char *out, size_t cap);
int dns_rdata_text(const struct dns_msg *m, const struct dns_rr *rr,
		   char *out, size_t cap);
uint32_t dns_rdata_key(const struct dns_msg *m, const struct dns_rr *rr);
uint32_t dns_wire_hash(const uint8_t *wire, size_t len);
size_t dns_wire_labels(const uint8_t *wire);
const uint8_t *dns_wire_parent(const uint8_t *wire, size_t *len);

/**
 * dns_question_matches() - does the reply's question equal what was sent?
 * @m:     parsed reply
 * @qname: wire name that was sent (WIRE_BUF buffer)
 * @qlen:  its length
 * @qtype: type that was sent
 *
 * The name is compared case-insensitively through the SIMD tier; the
 * receive buffer is padded, so the over-read of the kernel is safe.
 */
static inline bool dns_question_matches(const struct dns_msg *m,
					const uint8_t *qname, size_t qlen,
					uint16_t qtype)
{
	return m->qdcount == 1 && m->q_len == qlen && m->qtype == qtype &&
	       m->qclass == 1 && arch->eq_ci(m->buf + m->q_off, qname, qlen);
}

/**
 * dns_reply_ok() - header of a reply to one of our queries (RFC 1035 4.1.1):
 * QR set and OPCODE QUERY. Anything else is not an answer to what we sent.
 */
static inline bool dns_reply_ok(const struct dns_msg *m)
{
	return (m->flags & DNS_F_QR) && !(m->flags & DNS_F_OPCODE);
}

/**
 * dns_type_answers() - does a record of @rrtype answer a question for
 * @qtype? ANY is answered by every record at the name (RFC 1035 3.2.3,
 * including the RFC 8482 HINFO).
 */
static inline bool dns_type_answers(uint16_t rrtype, uint16_t qtype)
{
	return rrtype == qtype || qtype == DNS_T_ANY;
}

/* ---------------------------------------------------------------------- */
/* IPv4 helpers                                                           */
/* ---------------------------------------------------------------------- */

int ip4_parse(const char *s, size_t len, uint32_t *ip);
int ip4_text(uint32_t ip, char out[16]);
int ip4_ptr_wire(uint32_t ip, uint8_t *out);
int ip4_zone24_wire(uint32_t ip, uint8_t *out);

#endif /* DNSFAST_DNS_H */
