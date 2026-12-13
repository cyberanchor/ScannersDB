/*
 * mockdns.c - deterministic DNS server for dnsfast's offline tests.
 *
 * UDP and TCP on 127.0.0.1:PORT. Answers are a pure function of the
 * question (plus the fault options), so every scenario has an exact
 * expected result.
 *
 * Data:
 *   d.c.b.a.in-addr.arpa PTR   key = ip; key % H == 0 -> host-a-b-c-d.example.net
 *                              else NXDOMAIN (+SOA b.a.in-addr.arpa)
 *   NS c.b.a.in-addr.arpa      NODATA + SOA owner b.a.in-addr.arpa
 *   NS b.a.in-addr.arpa        ns1.mock.test, ns2.mock.test
 *   A ns1/ns2.mock.test        127.0.0.1
 *   X.lab.test A               X starts with 'h' or is www/mail/api, and
 *                              fnv(name) % H == 0 -> 10.k.k.k (else NXDOMAIN)
 *   cname.lab.test             CNAME target.lab.test, A 10.0.0.1
 *   types.lab.test             MX, TXT, CAA, SRV, AAAA, SOA records
 *   big.lab.test TXT           ~3 KB: TC over UDP, complete over TCP
 *   many.lab.test TXT          300 records (TC over UDP)
 *   flaky.lab.test TXT         3 records, but 2 of 3 replies are an empty
 *                              NOERROR with no TC and no SOA (1.1.1.1 bug)
 *   *.wild.test A              10.9.9.9 (real.wild.test -> 10.1.1.1)
 *   one.one.one.one A          1.1.1.1 1.0.0.1     dns.google A 8.8.8.8 8.8.4.4
 *   anything else              NXDOMAIN
 *
 * Faults (key = ip for PTR, fnv(name) otherwise):
 *   -S M  key % M == 1: SERVFAIL         -F M  key % M == 3: SERVFAIL twice
 *   -x M  key % M == 2: never answered   -l P  P %% random loss
 *   -D MS delay every answer             -r Q  answer budget q/s, rest dropped
 *   -T MS delay every TCP answer by MS (a timer per answer)
 *   -b A  listen on address A (default 127.0.0.1; all of 127/8 is local)
 *   -2    zones b.a.in-addr.arpa with b odd are served by ns3.mock.test,
 *         A 127.0.0.2 (a second authoritative server, run with -b 127.0.0.2)
 *   -U    accept TCP connections but never answer them (kept open, UDP is
 *         served as usual): a server whose TCP is dead
 *   -G    no TCP listener at all: connections are refused
 *   -t N  at most N concurrent TCP connections, further ones are accepted
 *         and closed at once (BIND tcp-clients exhausted)
 *   -k N  close a TCP connection right after answering N queries on it
 *         (NSD tcp-query-count); queries read beyond N are not answered.
 *         -k N:M closes only the first M connections so, later ones serve
 *         every query (a server that broke a few connections early)
 *   -o    answer the queries read in one batch from a connection in reverse
 *         order (out-of-order responses, RFC 7766 section 7)
 *   -i MS close TCP connections that read nothing for MS ms (idle timeout)
 *   -y    with -r: every over-budget UDP query gets an empty TC=1 reply
 *         (RRL slip 1; -s is slip 2). TCP is never rate-limited
 *   -e    with -r: RRL memory (BIND's 15 s window): every UDP query that
 *         arrives with the budget exhausted also takes a token, down to
 *         -15 x Q; answered only while tokens >= 1 (refill as usual, cap
 *         Q/10). After a burst nothing is answered for up to ~15 s, even
 *         if the client slows down. -s/-y slips still go out meanwhile
 *   -m A  ns2.mock.test is A instead of 127.0.0.1, so a zone served by
 *         {ns1, ns2} is the server set {127.0.0.1, A} (run a second mock
 *         with -b A)
 *   -w F  append the lower-case qname of every query (UDP and TCP) to F,
 *         one per line (buffered, flushed at exit)
 *   -N    NXDOMAIN -> A 6.6.6.6 (hijack) -W    one.one.one.one -> 9.9.9.99
 *   -B    first send a reply with a wrong question (spoof attempt)
 *   -O    FORMERR to every query with EDNS (old server)
 *   -A    authoritative only: REFUSED when RD=1
 *   -C M  PTR over UDP, key % M == 4: an empty TC=1 reply every time (the
 *         RRL "slip" of a rate-limited server; TCP answers normally)
 *   -K M  same, but only the first UDP query of each key slips
 *   -X M  /24s whose third octet c has c % M == M-1 do not exist: NS
 *         c.b.a.in-addr.arpa and every PTR in them are NXDOMAIN (+SOA b.a)
 *   -s    with -r: like RRL with slip 2, every second query over the budget
 *         gets an empty TC=1 reply instead of being dropped
 *   -L M  /24s whose third octet c has c % M == M-2 are lame: SERVFAIL to
 *         NS c.b.a.in-addr.arpa and to every PTR in them
 *   -J    with -L: only the NS query fails, the PTRs are answered as usual
 *   -Q N  with -L: a lame /24 fails only its first N queries (NS and PTR
 *         together), then answers: a server that came back
 *   -Y    with -X: the NS query still says NXDOMAIN, but the PTRs exist (a
 *         server that gets empty non-terminals wrong, RFC 8020 section 4)
 *   -R P  chaos: P %% of replies are damaged at random (garbage with the
 *         right id, cut short, bit flips, huge counts, pointer loops,
 *         random flags/rcode, trailing junk, sent twice; TCP: short)
 *   -Z    lab.test NODATA without the SOA (allowed, but rare)
 *   -E    PTR evil names: last octet 66 (newline, space), 77 (200 bytes),
 *         88 (two PTR records)
 *   -M    RFC breakers under bad.test (one rule each, see rfc_bad()):
 *         ttl (TTL 0x80000001), poison (extra A of another name), class
 *         (CH-class A beside the IN one), chain (CNAME chain out of
 *         order), dup (the same A twice), loop (CNAME loop), badvers
 *         (BADVERS to EDNS), any (RFC 8482 HINFO), tcpedns (TC over UDP,
 *         FORMERR to EDNS over TCP), nxsoa (NXDOMAIN + unrelated SOA);
 *         bogus: opt2 (two OPT), optan (OPT in the answer), alen (A with
 *         5 bytes), opcode (OPCODE 2), fwd (forward pointer owner), hdrptr
 *         (owner points into the header), long (owner of 257 octets),
 *         cnjunk (CNAME RDATA with a trailing byte), qr (QR=0);
 *         *.onion and *localhost: A 6.6.6.6, so a leaked query shows
 * TCP is persistent and pipelined (RFC 7766): any number of connections,
 * several length-prefixed queries per read or one split over many reads. A
 * length below 12, above 4096 or a query that does not parse closes only
 * that connection. -R P "short" breaks and closes its connection. -x (never
 * answered) leaves the stream open without a reply.
 * Stats on SIGINT/SIGTERM (tcp = TCP queries, tcpconn = connections).
 */
#define _GNU_SOURCE 1
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

static uint64_t hmod = 3, sfmod, ffmod, xmod, slipmod, slip1mod, nxmod;
static int brokenent, rrlslip, rrlslip1, lameptrok, tcpdead, twoauth, notcp, tcp_ooo;
static int tcp_idle_ms, tcp_max, rrlmem;
static unsigned long tcp_kq, tcp_km;
static uint8_t ns2addr[4] = { 127, 0, 0, 1 };
static FILE *wfile;
static uint64_t lfd_pause;	/* listener paused until (EMFILE) */
static const char *bindaddr = "127.0.0.1";
static uint64_t lamemod, lameq;
static uint32_t *lamecnt;
static uint8_t *slipseen;
static int lossp, delay_ms, tcp_delay_ms, hijack, wrong, bogus, noedns, authonly, evil, nosoa, chaosp, rfcbad;
static double rl;
static uint8_t *seen;
static unsigned long long n_rx, n_ans, n_drop, n_rl, n_tcp, n_tc, n_tcpconn;

/* -w: record a query name (non-printable bytes as \DDD) */
static void wlog(const char *t)
{
	if (!wfile)
		return;
	for (; *t; t++) {
		unsigned char ch = (unsigned char)*t;

		if (ch <= 0x20 || ch >= 0x7f || ch == '\\')
			fprintf(wfile, "\\%03u", ch);
		else
			fputc(ch, wfile);
	}
	fputc('\n', wfile);
}

static uint64_t now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}

struct q {
	const uint8_t *pkt;
	size_t len;
	uint16_t id, flags, qtype, qclass;
	size_t qend;		/* offset after question */
	uint8_t name[256];	/* lower-case wire */
	int nlen;
	char text[300];		/* lower-case presentation */
	bool edns, rd;
	uint16_t udp;
};

static int parse_q(struct q *q, const uint8_t *p, size_t len)
{
	size_t off = 12, o = 0;
	uint16_t ar;

	if (len < 12 || (p[2] & 0x80) || p[5] != 1 || p[4])
		return -1;
	q->pkt = p;
	q->len = len;
	q->id = (uint16_t)(p[0] << 8 | p[1]);
	q->flags = (uint16_t)(p[2] << 8 | p[3]);
	q->rd = p[2] & 1;
	ar = (uint16_t)(p[10] << 8 | p[11]);
	q->text[0] = 0;
	while (off < len && p[off]) {
		uint8_t l = p[off];

		if (l > 63 || off + 1 + l > len || o + 1 + l > 255)
			return -1;
		q->name[o++] = l;
		for (int i = 0; i < l; i++) {
			uint8_t c = p[off + 1 + i];

			if (c >= 'A' && c <= 'Z')
				c |= 0x20;
			q->name[o++] = c;
		}
		size_t tl = strlen(q->text);

		snprintf(q->text + tl, sizeof(q->text) - tl, "%s%.*s", tl ? "." : "",
			 l, (const char *)q->name + o - l);
		off += 1 + l;
	}
	if (off + 5 > len)
		return -1;
	q->name[o++] = 0;
	q->nlen = (int)o;
	off++;
	q->qtype = (uint16_t)(p[off] << 8 | p[off + 1]);
	q->qclass = (uint16_t)(p[off + 2] << 8 | p[off + 3]);
	q->qend = off + 4;
	q->edns = false;
	q->udp = 512;
	if (ar && q->qend + 11 <= len && p[q->qend] == 0 && p[q->qend + 1] == 0 &&
	    p[q->qend + 2] == 41) {
		q->edns = true;
		q->udp = (uint16_t)(p[q->qend + 3] << 8 | p[q->qend + 4]);
		if (q->udp < 512)
			q->udp = 512;
	}
	return 0;
}

struct r {
	uint8_t b[8192];
	size_t n;
	uint16_t an, ns, ar;
};

static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

static void r_init(struct r *r, const struct q *q, int rcode, bool aa)
{
	memcpy(r->b, q->pkt, q->qend);		/* header + question, case kept */
	r->b[2] = (uint8_t)(0x80 | (q->flags >> 8 & 0x01) | (aa ? 0x04 : 0));
	r->b[3] = (uint8_t)(0x80 | rcode);
	put16(r->b + 6, 0);
	put16(r->b + 8, 0);
	put16(r->b + 10, 0);
	r->n = q->qend;
	r->an = r->ns = r->ar = 0;
}

static int wire_of(const char *t, uint8_t *o)
{
	int n = 0;

	while (*t) {
		const char *d = strchr(t, '.');
		int l = d ? (int)(d - t) : (int)strlen(t);

		o[n++] = (uint8_t)l;
		memcpy(o + n, t, (size_t)l);
		n += l;
		t += l + (d ? 1 : 0);
	}
	o[n++] = 0;
	return n;
}

/* owner: NULL = pointer to the question name */
static void r_rr(struct r *r, const char *owner, uint16_t type, const void *rd,
		 size_t rdlen, bool auth_sec)
{
	uint8_t *p = r->b + r->n;

	if (r->n + 300 + rdlen > sizeof(r->b))
		return;
	if (owner) {
		int l = wire_of(owner, p);

		p += l;
	} else {
		*p++ = 0xc0;
		*p++ = 0x0c;
	}
	put16(p, type);
	put16(p + 2, 1);
	p[4] = 0; p[5] = 0; p[6] = 0x0e; p[7] = 0x10;	/* ttl 3600 */
	put16(p + 8, (unsigned)rdlen);
	memcpy(p + 10, rd, rdlen);
	r->n = (size_t)(p + 10 + rdlen - r->b);
	if (auth_sec)
		r->ns++;
	else
		r->an++;
}

static void r_a(struct r *r, const char *owner, uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	uint8_t ip[4] = { a, b, c, d };

	r_rr(r, owner, 1, ip, 4, false);
}

static void r_name(struct r *r, const char *owner, uint16_t type, const char *target)
{
	uint8_t w[300];

	r_rr(r, owner, type, w, (size_t)wire_of(target, w), false);
}

static void r_soa(struct r *r, const char *zone)
{
	uint8_t rd[600];
	int n = wire_of("ns1.mock.test", rd);

	n += wire_of("hostmaster.mock.test", rd + n);
	memset(rd + n, 0, 20);
	rd[n + 3] = 1;
	rd[n + 19] = 60;
	r_rr(r, zone, 6, rd, (size_t)n + 20, true);
}

static void r_finish(struct r *r)
{
	put16(r->b + 6, r->an);
	put16(r->b + 8, r->ns);
	put16(r->b + 10, r->ar);
}

/* any record: owner text ("" = root), NULL = pointer to the question */
static void r_rrx(struct r *r, const char *owner, uint16_t type, uint16_t cls,
		  uint32_t ttl, const void *rd, size_t rdlen, int sec)
{
	uint8_t *p = r->b + r->n;

	if (owner && !*owner)
		*p++ = 0;
	else if (owner)
		p += wire_of(owner, p);
	else {
		*p++ = 0xc0;
		*p++ = 0x0c;
	}
	put16(p, type);
	put16(p + 2, cls);
	put16(p + 4, ttl >> 16);
	put16(p + 6, ttl & 0xffff);
	put16(p + 8, (unsigned)rdlen);
	if (rdlen)
		memcpy(p + 10, rd, rdlen);
	r->n = (size_t)(p + 10 + rdlen - r->b);
	if (sec == 0)
		r->an++;
	else if (sec == 1)
		r->ns++;
	else
		r->ar++;
}

static void r_opt(struct r *r, uint8_t ext)
{
	r_rrx(r, "", 41, 1232, (uint32_t)ext << 24, NULL, 0, 2);
}

static bool ends_with(const char *s, const char *suf);

static const uint8_t ip10[4] = { 10, 0, 0, 1 };
static const uint8_t ip127[4] = { 127, 0, 0, 1 };

/* -M: replies that break one RFC rule each. Return -1 if not a bad.test name. */
static int rfc_bad(const struct q *q, struct r *r, bool tcp)
{
	const char *t = q->text;
	uint8_t w[300];
	int n;

	if (!strcmp(t + (strlen(t) > 6 ? strlen(t) - 6 : 0), ".onion") ||
	    strstr(t, "localhost")) {
		r_init(r, q, 0, true);
		r_a(r, NULL, 6, 6, 6, 6);
		r_finish(r);
		return 0;
	}
	if (!ends_with(t, "bad.test") || !strcmp(t, "bad.test"))
		return -1;
	r_init(r, q, 0, true);
	if (!strcmp(t, "ttl.bad.test")) {
		r_rrx(r, NULL, 1, 1, 0x80000001u, ip10, 4, 0);
	} else if (!strcmp(t, "poison.bad.test")) {
		r_a(r, NULL, 10, 0, 0, 2);
		r_a(r, "victim.example.org", 6, 6, 6, 6);
	} else if (!strcmp(t, "class.bad.test")) {
		static const uint8_t evil[4] = { 6, 6, 6, 6 };

		r_rrx(r, NULL, 1, 3, 60, evil, 4, 0);
		r_a(r, NULL, 10, 0, 0, 4);
	} else if (!strcmp(t, "chain.bad.test")) {
		r_a(r, "c2.bad.test", 10, 0, 0, 6);
		r_name(r, "c1.bad.test", 5, "c2.bad.test");
		r_name(r, NULL, 5, "c1.bad.test");
	} else if (!strcmp(t, "dup.bad.test")) {
		r_a(r, NULL, 10, 0, 0, 5);
		r_a(r, NULL, 10, 0, 0, 5);
	} else if (!strcmp(t, "loop.bad.test")) {
		r_name(r, NULL, 5, "l2.bad.test");
		r_name(r, "l2.bad.test", 5, "loop.bad.test");
	} else if (!strcmp(t, "badvers.bad.test")) {
		if (q->edns)
			r_opt(r, 1);		/* RCODE 16 = 1 << 4 | 0 */
		else
			r_a(r, NULL, 10, 0, 0, 3);
	} else if (!strcmp(t, "any.bad.test")) {
		r_rrx(r, NULL, 13, 1, 3789, "\7RFC8482\0", 9, 0);
	} else if (!strcmp(t, "tcpedns.bad.test")) {
		if (!tcp) {
			r->b[2] |= 0x02;	/* TC */
			r_finish(r);
			return 2;
		}
		if (q->edns)
			r->b[3] = (uint8_t)(0x80 | 1);	/* FORMERR */
		else
			r_rrx(r, NULL, 16, 1, 60, "\2ok", 3, 0);
	} else if (!strcmp(t, "nxsoa.bad.test")) {
		r->b[3] = 0x83;
		r_soa(r, "victim.example.org");
	} else if (!strcmp(t, "opt2.bad.test")) {
		r_rrx(r, NULL, 1, 1, 60, ip10, 4, 0);
		r_opt(r, 0);
		r_opt(r, 0);
	} else if (!strcmp(t, "optan.bad.test")) {
		r_rrx(r, "", 41, 1232, 0, NULL, 0, 0);
		r_rrx(r, NULL, 1, 1, 60, ip10, 4, 0);
	} else if (!strcmp(t, "alen.bad.test")) {
		r_rrx(r, NULL, 1, 1, 60, "\12\0\0\1\1", 5, 0);
	} else if (!strcmp(t, "opcode.bad.test")) {
		r->b[2] |= 2 << 3;
		r_rrx(r, NULL, 1, 1, 60, ip10, 4, 0);
	} else if (!strcmp(t, "qr.bad.test")) {
		r->b[2] &= 0x7f;
		r_rrx(r, NULL, 1, 1, 60, ip10, 4, 0);
	} else if (!strcmp(t, "fwd.bad.test")) {
		uint8_t *p = r->b + r->n;

		/* owner = pointer to the A record's own RDATA, 12 bytes ahead */
		p[0] = (uint8_t)(0xc0 | (r->n + 12) >> 8);
		p[1] = (uint8_t)(r->n + 12);
		put16(p + 2, 1); put16(p + 4, 1); put16(p + 6, 0); put16(p + 8, 60);
		put16(p + 10, 4);
		p[12] = 0; p[13] = 0; p[14] = 0; p[15] = 1;
		r->n += 16;
		r->an++;
	} else if (!strcmp(t, "hdrptr.bad.test")) {
		uint8_t *p = r->b + r->n;

		p[0] = 0xc0;
		p[1] = 0x04;
		put16(p + 2, 1); put16(p + 4, 1); put16(p + 6, 0); put16(p + 8, 60);
		put16(p + 10, 4);
		memcpy(p + 12, ip10, 4);
		r->n += 16;
		r->an++;
	} else if (!strcmp(t, "long.bad.test")) {
		/* an additional record holding 3 x 63-octet labels, then an
		 * answer whose owner adds one more label by pointer: 257 */
		uint8_t rd[200];
		size_t at;

		for (int k = 0; k < 3; k++) {
			rd[k * 64] = 63;
			memset(rd + k * 64 + 1, 'a', 63);
		}
		rd[192] = 0;
		r_rrx(r, NULL, 1, 1, 60, ip10, 4, 0);
		r_rrx(r, NULL, 99, 1, 60, rd, 193, 2);
		at = r->n - 193;
		uint8_t *p = r->b + r->n;

		p[0] = 63;
		memset(p + 1, 'b', 63);
		p[64] = (uint8_t)(0xc0 | at >> 8);
		p[65] = (uint8_t)at;
		put16(p + 66, 1); put16(p + 68, 1); put16(p + 70, 0); put16(p + 72, 60);
		put16(p + 74, 4);
		memcpy(p + 76, ip10, 4);
		r->n += 80;
		r->ar++;
	} else if (!strcmp(t, "cnjunk.bad.test")) {
		n = wire_of("c1.bad.test", w);
		w[n++] = 'X';
		r_rrx(r, NULL, 5, 1, 60, w, (size_t)n, 0);
	} else {
		r->b[3] = 0x83;
	}
	r_finish(r);
	return 0;
}

static uint64_t fnv(const char *s)
{
	uint64_t h = 0xcbf29ce484222325ULL;

	while (*s) {
		h ^= (uint8_t)*s++;
		h *= 0x100000001b3ULL;
	}
	return h;
}

static bool ends_with(const char *s, const char *suf)
{
	size_t a = strlen(s), b = strlen(suf);

	return a >= b && !strcmp(s + a - b, suf) && (a == b || s[a - b - 1] == '.');
}

/* Return 0 = answer in r, 1 = drop, 2 = TCP needed (TC). */
static int answer(const struct q *q, struct r *r, bool tcp)
{
	unsigned a, b, c, d;
	char tail[64];
	uint64_t key;
	bool is_ptr = sscanf(q->text, "%u.%u.%u.%u.in-addr.arp%1s", &d, &c, &b, &a, tail) == 5;
	int rcode = 0;

	if (is_ptr)
		key = ((uint64_t)a << 24) | (b << 16) | (c << 8) | d;
	else
		key = fnv(q->text);

	if (noedns && q->edns) {
		r_init(r, q, 1, false);
		r->n = 12;		/* FORMERR without question, like old BIND */
		put16(r->b + 4, 0);
		return 0;
	}
	if (authonly && q->rd) {
		r_init(r, q, 5, false);
		return 0;
	}
	if (rfcbad) {
		int b = rfc_bad(q, r, tcp);

		if (b >= 0)
			return b;
	}
	if (xmod && key % xmod == 2)
		return 1;
	if (sfmod && key % sfmod == 1) {
		r_init(r, q, 2, false);
		return 0;
	}
	if (ffmod && key % ffmod == 3 && seen[key & 0xffffff] < 2) {
		seen[key & 0xffffff]++;
		r_init(r, q, 2, false);
		return 0;
	}

	if (is_ptr && q->qtype == 12 && !tcp &&
	    ((slipmod && key % slipmod == 4) ||
	     (slip1mod && key % slip1mod == 4 && !slipseen[key & 0xffffff]))) {
		slipseen[key & 0xffffff] = 1;	/* -K: once per key */
		r_init(r, q, 0, false);
		r->b[2] |= 0x02;	/* TC, nothing else: RRL slip */
		return 2;
	}
	if (is_ptr && q->qtype == 12) {
		uint32_t ip = (uint32_t)key;
		char host[300], zone[64];

		snprintf(zone, sizeof(zone), "%u.%u.in-addr.arpa", b, a);
		if (lamemod && c % lamemod == lamemod - 2 && !lameptrok &&
		    (!lameq || lamecnt[key >> 8 & 0xffff]++ < lameq)) {
			r_init(r, q, 2, false);		/* lame: SERVFAIL */
			return 0;
		}
		if (nxmod && c % nxmod == nxmod - 1 && !brokenent) {
			r_init(r, q, 3, true);
			r_soa(r, zone);
			r_finish(r);
			return 0;
		}
		if (ip % hmod == 0) {
			r_init(r, q, 0, true);
			if (evil && d == 66)
				snprintf(host, sizeof(host), "bad\\010host x.example.net");
			else if (evil && d == 77)
				snprintf(host, sizeof(host),
					 "%.60s.%.60s.%.60s.long.example.net",
					 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
					 "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
			else
				snprintf(host, sizeof(host), "host-%u-%u-%u-%u.example.net",
					 a, b, c, d);
			if (evil && d == 66) {
				uint8_t w[64] = { 8, 'b', 'a', 'd', '\n', 'h', 'o', 's', 't',
						  3, 'x', ' ', 'y', 7, 'e', 'x', 'a', 'm',
						  'p', 'l', 'e', 3, 'n', 'e', 't', 0 };

				r_rr(r, NULL, 12, w, 26, false);
			} else {
				r_name(r, NULL, 12, host);
			}
			if (evil && d == 88)
				r_name(r, NULL, 12, "second.example.net");
		} else {
			r_init(r, q, hijack ? 0 : 3, true);
			if (hijack)
				r_a(r, NULL, 6, 6, 6, 6);
			else
				r_soa(r, zone);
		}
		r_finish(r);
		return 0;
	}
	if (q->qtype == 2 && ends_with(q->text, "in-addr.arpa")) {
		int labels = 1;

		for (const char *p = q->text; *p; p++)
			labels += *p == '.';
		r_init(r, q, 0, true);
		if (labels == 5) {		/* c.b.a.in-addr.arpa: inside /16 zone */
			const char *z = strchr(q->text, '.') + 1;
			unsigned zc = (unsigned)atoi(q->text);

			if (nxmod && zc % nxmod == nxmod - 1)
				r->b[3] = 0x83;	/* NXDOMAIN: no such /24 */
			if (lamemod && zc % lamemod == lamemod - 2 &&
			    (!lameq || lamecnt[((unsigned)atoi(z) << 8 | zc) & 0xffff]++ < lameq)) {
				r_init(r, q, 2, false);	/* lame: SERVFAIL */
				return 0;
			}
			r_soa(r, z);
		} else if (labels == 4) {	/* b.a.in-addr.arpa: the zone */
			if (twoauth && atoi(q->text) % 2) {
				r_name(r, NULL, 2, "ns3.mock.test");
			} else {
				r_name(r, NULL, 2, "ns1.mock.test");
				r_name(r, NULL, 2, "ns2.mock.test");
			}
		} else {
			r_soa(r, "in-addr.arpa");
		}
		r_finish(r);
		return 0;
	}
	if (!strcmp(q->text, "ns3.mock.test")) {
		r_init(r, q, 0, true);
		if (q->qtype == 1)
			r_a(r, NULL, 127, 0, 0, 2);
		r_finish(r);
		return 0;
	}
	if (!strcmp(q->text, "ns1.mock.test") || !strcmp(q->text, "ns2.mock.test")) {
		const uint8_t *ip = q->text[2] == '2' ? ns2addr : ip127;

		r_init(r, q, 0, true);
		if (q->qtype == 1)
			r_a(r, NULL, ip[0], ip[1], ip[2], ip[3]);
		r_finish(r);
		return 0;
	}
	if (!strcmp(q->text, "one.one.one.one") || !strcmp(q->text, "dns.google")) {
		bool one = q->text[0] == 'o';

		r_init(r, q, 0, false);
		if (q->qtype == 1) {
			if (one && wrong) {
				r_a(r, NULL, 9, 9, 9, 99);
			} else if (one) {
				r_a(r, NULL, 1, 1, 1, 1);
				r_a(r, NULL, 1, 0, 0, 1);
			} else {
				r_a(r, NULL, 8, 8, 8, 8);
				r_a(r, NULL, 8, 8, 4, 4);
			}
		}
		r_finish(r);
		return 0;
	}
	if (ends_with(q->text, "wild.test") && strcmp(q->text, "wild.test")) {
		r_init(r, q, 0, true);
		if (q->qtype == 1) {
			if (!strcmp(q->text, "real.wild.test"))
				r_a(r, NULL, 10, 1, 1, 1);
			else
				r_a(r, NULL, 10, 9, 9, 9);
		}
		r_finish(r);
		return 0;
	}
	if (!strcmp(q->text, "cname.lab.test")) {
		r_init(r, q, 0, true);
		r_name(r, NULL, 5, "target.lab.test");
		if (q->qtype == 1)
			r_a(r, "target.lab.test", 10, 0, 0, 1);
		r_finish(r);
		return 0;
	}
	if (!strcmp(q->text, "types.lab.test")) {
		uint8_t rd[300];
		int n;

		r_init(r, q, 0, true);
		switch (q->qtype) {
		case 15:
			put16(rd, 10);
			n = wire_of("mx.lab.test", rd + 2);
			r_rr(r, NULL, 15, rd, (size_t)n + 2, false);
			break;
		case 16: {
			static const uint8_t txt[] = "\x0bhello world\x08q\"uote\\x";

			r_rr(r, NULL, 16, txt, sizeof(txt) - 1, false);
			break;
		}
		case 257: {
			static const uint8_t caa[] = "\x00\x05issueletsencrypt.org";

			r_rr(r, NULL, 257, caa, sizeof(caa) - 1, false);
			break;
		}
		case 33:
			put16(rd, 1); put16(rd + 2, 5); put16(rd + 4, 443);
			n = wire_of("svc.lab.test", rd + 6);
			r_rr(r, NULL, 33, rd, (size_t)n + 6, false);
			break;
		case 28: {
			uint8_t v6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };

			r_rr(r, NULL, 28, v6, 16, false);
			break;
		}
		case 6:
			/* the answer's owner is the question name (RFC 1034
			 * 4.3.2); a SOA of the parent would be out of chain */
			r_soa(r, "types.lab.test");
			/* move it to the answer section */
			r->an = r->ns;
			r->ns = 0;
			break;
		}
		r_finish(r);
		return 0;
	}
	if (!strcmp(q->text, "many.lab.test") ||
	    !strcmp(q->text, "flaky.lab.test")) {
		/*
		 * many: 300 TXT records (more than one reply used to keep).
		 * flaky: like 1.1.1.1 in 2026, two of every three replies are
		 * an empty NOERROR without TC and without SOA, on UDP and TCP.
		 */
		static unsigned flaky_n;
		bool many = q->text[0] == 'm';
		int cnt = many ? 300 : 3;

		r_init(r, q, 0, true);
		if (!many && __atomic_fetch_add(&flaky_n, 1, __ATOMIC_RELAXED) % 3 != 2) {
			r_finish(r);
			return 0;
		}
		for (int i = 0; q->qtype == 16 && i < cnt; i++) {
			uint8_t s[6] = { 5, 't', (uint8_t)('0' + i / 100),
					 (uint8_t)('0' + i / 10 % 10), (uint8_t)('0' + i % 10), 'x' };

			r_rr(r, NULL, 16, s, 6, false);
		}
		r_finish(r);
		if (!tcp && r->n > (q->edns ? (size_t)(q->udp < 1232 ? q->udp : 1232) : 512)) {
			r->n = q->qend;
			put16(r->b + 6, 0);
			put16(r->b + 8, 0);
			r->b[2] |= 0x02;	/* TC */
			return 2;
		}
		return 0;
	}
	if (!strcmp(q->text, "big.lab.test")) {
		r_init(r, q, 0, true);
		if (q->qtype == 16) {
			uint8_t s[256];

			memset(s + 1, 'z', 250);
			s[0] = 250;
			for (int i = 0; i < 12; i++) {
				s[1] = (uint8_t)('a' + i);
				r_rr(r, NULL, 16, s, 251, false);
			}
		}
		r_finish(r);
		if (!tcp && r->n > (q->edns ? (size_t)(q->udp < 1232 ? q->udp : 1232) : 512)) {
			r->n = q->qend;
			put16(r->b + 6, 0);
			put16(r->b + 8, 0);
			r->b[2] |= 0x02;	/* TC */
			return 2;
		}
		return 0;
	}
	if (ends_with(q->text, "lab.test") && strcmp(q->text, "lab.test")) {
		/* only "h..." labels and a few words exist: random probes miss */
		bool exists = key % hmod == 0 &&
			      (q->text[0] == 'h' || !strncmp(q->text, "www.", 4) ||
			       !strncmp(q->text, "mail.", 5) || !strncmp(q->text, "api.", 4));

		if (exists && q->qtype == 1) {
			r_init(r, q, 0, true);
			r_a(r, NULL, 10, (uint8_t)(key >> 8), (uint8_t)(key >> 16),
			    (uint8_t)(key >> 24));
		} else if (exists) {
			r_init(r, q, 0, true);
			if (!nosoa)
				r_soa(r, "lab.test");
		} else {
			r_init(r, q, 3, true);
			r_soa(r, "lab.test");
		}
		r_finish(r);
		return 0;
	}
	rcode = hijack ? 0 : 3;
	r_init(r, q, rcode, false);
	if (hijack && q->qtype == 1)
		r_a(r, NULL, 6, 6, 6, 6);
	r_finish(r);
	return 0;
}

#define QMAX 65536
struct delayed {
	uint64_t due;
	struct sockaddr_in to;
	uint16_t len;
	uint8_t pkt[1500];
};
static struct delayed *dq;
static unsigned dqh, dqt;

static uint64_t chaos_s = 0x9e3779b97f4a7c15ULL;

static uint32_t crnd(void)
{
	chaos_s ^= chaos_s << 13;
	chaos_s ^= chaos_s >> 7;
	chaos_s ^= chaos_s << 17;
	return (uint32_t)(chaos_s >> 16);
}

/*
 * chaos() - damage a finished reply. Return: how many copies to send
 * (0 = drop, 2 = duplicate). The id is kept in most cases so the damaged
 * packet gets past the id check and reaches the parser.
 */
static int chaos(struct r *r)
{
	size_t n = r->n;

	if (!chaosp || (int)(crnd() % 100) >= chaosp)
		return 1;
	switch (crnd() % 10) {
	case 0:			/* garbage of random length, right id */
		r->n = crnd() % 600;
		for (size_t i = 2; i < r->n; i++)
			r->b[i] = (uint8_t)crnd();
		if (r->n > 2)
			r->b[2] |= 0x80;	/* QR */
		break;
	case 1:			/* cut short */
		r->n = n ? crnd() % n : 0;
		break;
	case 2:			/* bit flips after the id */
		for (int k = 1 + crnd() % 8; k-- && n > 2; )
			r->b[2 + crnd() % (n - 2)] ^= (uint8_t)(1u << (crnd() % 8));
		break;
	case 3:			/* counts far beyond the data */
		if (n >= 12) {
			put16(r->b + 6 + 2 * (crnd() % 3), crnd() & 0xffff);
		}
		break;
	case 4:			/* compression pointer loop or forward pointer */
		if (n > 14) {
			size_t at = 12 + crnd() % (n - 13);

			r->b[at] = 0xc0;
			r->b[at + 1] = (uint8_t)(crnd() % 2 ? at : crnd());
		}
		break;
	case 5:			/* random flags and rcode */
		if (n >= 4) {
			r->b[2] = (uint8_t)(0x80 | crnd());
			r->b[3] = (uint8_t)crnd();
		}
		break;
	case 6:			/* trailing junk */
		for (int k = crnd() % 200; k-- && r->n < sizeof(r->b); )
			r->b[r->n++] = (uint8_t)crnd();
		break;
	case 7:
		return 2;	/* duplicate */
	case 8:
		return 0;	/* silence */
	default:		/* wrong id: a stray */
		if (n >= 2)
			r->b[crnd() % 2] ^= 0x5a;
		break;
	}
	return 1;
}

/*
 * TCP: persistent, pipelined connections (RFC 7766), all non-blocking and
 * driven by the main poll() loop. Per connection:
 *   in    input reassembly buffer: 2-byte length + message, one message at
 *         most INMAX long (longer = the connection is closed)
 *   out   bytes waiting for the socket (partial writes, POLLOUT)
 *   dq    answers held back by -T (FIFO, the delay is constant)
 * Memory per connection is bounded: reading stops while held bytes (out +
 * dq) are over OUTCAP, so a client that does not read cannot grow it.
 * States: open -> closing (EOF, protocol error, -k reached, short fault):
 * no more reads, pending answers are still sent, then the socket is closed.
 */
#define MAXC	16384		/* connection table (and fd) limit */
#define INMAX	4096		/* longest accepted query */
#define INCAP	(2 + INMAX)
#define MAXBATCH 300		/* > INCAP / (2 + 12) */
#define OUTCAP	(512 * 1024)
#define LINGER_US 5000000ULL	/* a closing connection that cannot drain */

struct dans {
	struct dans *next;
	uint64_t due;
	size_t len;
	uint8_t data[];		/* length prefix + message */
};

struct conn {
	int fd;
	bool closing, eof;
	uint64_t last_rx, kill_at;
	unsigned long nans;
	unsigned long long seq;	/* accept order, from 1 */
	size_t inlen;
	uint8_t in[INCAP];
	uint8_t *out;
	size_t olen, ooff, ocap;
	struct dans *dh, *dt;
	size_t dbytes;
};

static struct conn *conns[MAXC];
static struct pollfd pfd[MAXC + 2];
static int nconn;
static uint64_t tnow;

static size_t c_held(const struct conn *c) { return c->olen - c->ooff + c->dbytes; }

static void c_free(struct conn *c)
{
	struct dans *d;

	while ((d = c->dh)) {
		c->dh = d->next;
		free(d);
	}
	close(c->fd);
	free(c->out);
	free(c);
}

static void c_closing(struct conn *c)
{
	if (!c->closing) {
		c->closing = true;
		c->kill_at = tnow + LINGER_US + (uint64_t)tcp_delay_ms * 1000;
	}
}

/* append raw bytes to the output buffer; false = out of memory */
static bool c_put(struct conn *c, const uint8_t *p, size_t n)
{
	if (c->ooff == c->olen)
		c->ooff = c->olen = 0;
	if (c->olen + n > c->ocap) {
		size_t cap = c->ocap ? c->ocap : 4096;
		uint8_t *o;

		if (c->ooff) {
			memmove(c->out, c->out + c->ooff, c->olen - c->ooff);
			c->olen -= c->ooff;
			c->ooff = 0;
		}
		while (cap < c->olen + n)
			cap *= 2;
		if (cap > c->ocap) {
			o = realloc(c->out, cap);
			if (!o)
				return false;
			c->out = o;
			c->ocap = cap;
		}
	}
	memcpy(c->out + c->olen, p, n);
	c->olen += n;
	return true;
}

/* queue one framed answer (now, or after -T). false = drop the connection */
static bool c_answer(struct conn *c, const uint8_t *msg, size_t n, unsigned promise)
{
	uint8_t hdr[2];

	hdr[0] = (uint8_t)(promise >> 8);
	hdr[1] = (uint8_t)promise;
	if (!tcp_delay_ms)
		return c_put(c, hdr, 2) && c_put(c, msg, n);
	struct dans *d = malloc(sizeof(*d) + 2 + n);

	if (!d)
		return false;
	d->next = NULL;
	d->due = tnow + (uint64_t)tcp_delay_ms * 1000;
	d->len = 2 + n;
	memcpy(d->data, hdr, 2);
	memcpy(d->data + 2, msg, n);
	if (c->dt)
		c->dt->next = d;
	else
		c->dh = d;
	c->dt = d;
	c->dbytes += d->len;
	return true;
}

/* handle one query message; false = drop the connection at once */
static bool c_query(struct conn *c, const uint8_t *m, size_t len)
{
	static struct r r;
	struct q q;
	unsigned promise;
	int a, copies;

	n_tcp++;
	if (parse_q(&q, m, len)) {
		c_closing(c);
		return true;
	}
	wlog(q.text);
	a = answer(&q, &r, true);
	if (a == 1)		/* -x: never answered, the stream stays up */
		return true;
	copies = chaos(&r);
	if (!copies) {
		c_closing(c);
		return true;
	}
	promise = (unsigned)r.n;
	if (chaosp && crnd() % 8 == 0) {	/* promise more than is sent */
		promise += (1 + crnd() % 4) * 256;
		c_closing(c);			/* the stream is broken */
	}
	if (!c_answer(c, r.b, r.n, promise))
		return false;
	c->nans++;
	if (tcp_kq && c->nans >= tcp_kq && (!tcp_km || c->seq <= tcp_km))
		c_closing(c);
	return true;
}

/* answer the complete messages in the input buffer (one batch) */
static bool c_process(struct conn *c)
{
	size_t off[MAXBATCH], len[MAXBATCH], pos = 0;
	int nm = 0;

	while (nm < MAXBATCH && c->inlen - pos >= 2) {
		size_t l = (size_t)(c->in[pos] << 8 | c->in[pos + 1]);

		if (l < 12 || l > INMAX) {	/* not DNS: break the stream */
			c_closing(c);
			pos = c->inlen;
			break;
		}
		if (c->inlen - pos < 2 + l)
			break;
		off[nm] = pos + 2;
		len[nm++] = l;
		pos += 2 + l;
	}
	for (int i = 0; i < nm && !c->closing; i++) {
		int k = tcp_ooo ? nm - 1 - i : i;

		if (!c_query(c, c->in + off[k], len[k]))
			return false;
	}
	if (c->closing)
		pos = c->inlen;
	memmove(c->in, c->in + pos, c->inlen - pos);
	c->inlen -= pos;
	return true;
}

/* one round for a connection; false = close and free it */
static bool c_step(struct conn *c, short rev)
{
	if (rev & (POLLERR | POLLNVAL))
		return false;
	if (tcpdead)		/* -U: kept open, never read */
		return !(rev & POLLHUP);
	if (tcp_idle_ms && !c->closing && tnow >= c->last_rx + (uint64_t)tcp_idle_ms * 1000)
		return false;
	if (rev & (POLLIN | POLLHUP)) {
		for (int k = 0; k < 16 && !c->closing && c->inlen < INCAP &&
		     c_held(c) < OUTCAP; k++) {
			ssize_t n = recv(c->fd, c->in + c->inlen, INCAP - c->inlen, 0);

			if (n > 0) {
				c->inlen += (size_t)n;
				c->last_rx = tnow;
				if (!c_process(c))
					return false;
			} else if (n == 0) {
				c_closing(c);		/* EOF: drain, then close */
			} else if (errno == EINTR) {
				k--;
			} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
				break;
			} else {
				return false;
			}
		}
	}
	if (c->inlen && !c->closing && c_held(c) < OUTCAP && !c_process(c))
		return false;
	for (struct dans *d; (d = c->dh) && d->due <= tnow; ) {
		c->dh = d->next;
		if (!c->dh)
			c->dt = NULL;
		c->dbytes -= d->len;
		if (!c_put(c, d->data, d->len)) {
			free(d);
			return false;
		}
		free(d);
	}
	while (c->ooff < c->olen) {
		ssize_t n = send(c->fd, c->out + c->ooff, c->olen - c->ooff, MSG_NOSIGNAL);

		if (n > 0) {
			c->ooff += (size_t)n;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			break;
		} else {
			return false;
		}
	}
	if (c->closing && c->ooff == c->olen && !c->dh)
		return false;
	if (c->closing && tnow >= c->kill_at)
		return false;
	return true;
}

static void tcp_accept(int lfd)
{
	for (int i = 0; i < 64; i++) {
		int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		struct conn *c;
		int one = 1;

		if (fd < 0) {
			if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS ||
			    errno == ENOMEM)
				lfd_pause = tnow + 10000;
			else if (errno != EAGAIN && errno != EWOULDBLOCK &&
				 errno != EINTR && errno != ECONNABORTED)
				perror("mockdns: accept");
			return;
		}
		n_tcpconn++;
		if (nconn >= MAXC || (tcp_max && nconn >= tcp_max) ||
		    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one))) {
			close(fd);
			continue;
		}
		c = calloc(1, sizeof(*c));
		if (!c) {
			close(fd);
			continue;
		}
		c->fd = fd;
		c->seq = n_tcpconn;
		c->last_rx = tnow;
		conns[nconn++] = c;
	}
}

/* build the pollfd set; returns the poll timeout in ms (<= tmo) */
static int tcp_prepare(int tmo)
{
	uint64_t next = UINT64_MAX;

	for (int i = 0; i < nconn; i++) {
		struct conn *c = conns[i];
		short ev = 0;

		if (!tcpdead && !c->closing && c->inlen < INCAP && c_held(c) < OUTCAP)
			ev |= POLLIN;
		if (c->ooff < c->olen)
			ev |= POLLOUT;
		pfd[2 + i] = (struct pollfd){ c->fd, ev, 0 };
		if (c->dh && c->dh->due < next)
			next = c->dh->due;
		if (tcp_idle_ms && !tcpdead && !c->closing &&
		    c->last_rx + (uint64_t)tcp_idle_ms * 1000 < next)
			next = c->last_rx + (uint64_t)tcp_idle_ms * 1000;
		if (c->closing && c->kill_at < next)
			next = c->kill_at;
		if (c->inlen && !c->closing && c_held(c) < OUTCAP)
			tmo = 0;	/* buffered queries still to answer */
	}
	if (next != UINT64_MAX) {
		uint64_t ms = next > tnow ? (next - tnow + 999) / 1000 : 0;

		if (ms < (uint64_t)tmo)
			tmo = (int)ms;
	}
	return tmo;
}

static void tcp_run(void)
{
	for (int i = nconn - 1; i >= 0; i--) {
		if (c_step(conns[i], pfd[2 + i].revents))
			continue;
		c_free(conns[i]);
		conns[i] = conns[--nconn];
	}
}

static void tcp_free_all(void)
{
	while (nconn > 0)
		c_free(conns[--nconn]);
}

#define MB 64
static struct mmsghdr rxm[MB], txm[2 * MB];
static struct iovec rxv[MB], txv[2 * MB];
static struct sockaddr_in rxa[MB], txa[2 * MB];
static uint8_t rxb[MB][2048], txb[2 * MB][1500];
static int ntx;

static void tx_add(int i, const struct sockaddr_in *to, size_t len)
{
	txa[i] = *to;
	txv[i].iov_base = txb[i];
	txv[i].iov_len = len;
	txm[i].msg_hdr.msg_iov = &txv[i];
	txm[i].msg_hdr.msg_iovlen = 1;
	txm[i].msg_hdr.msg_name = &txa[i];
	txm[i].msg_hdr.msg_namelen = sizeof(txa[i]);
}

int main(int argc, char **argv)
{
	int port = 15353, c, fd, lfd = -1, one = 1;
	struct sockaddr_in sa = { .sin_family = AF_INET };
	double tokens = 0;
	uint64_t last = now_us();
	static struct r r;

	while ((c = getopt(argc, argv, "p:H:S:F:x:l:D:T:r:NWBOAEZR:MC:K:X:YsL:JQ:Ub:2yk:oi:Gt:m:w:e")) != -1) {
		switch (c) {
		case 'p': port = atoi(optarg); break;
		case 'H': hmod = strtoull(optarg, NULL, 0); break;
		case 'S': sfmod = strtoull(optarg, NULL, 0); break;
		case 'F': ffmod = strtoull(optarg, NULL, 0); break;
		case 'x': xmod = strtoull(optarg, NULL, 0); break;
		case 'l': lossp = atoi(optarg); break;
		case 'D': delay_ms = atoi(optarg); break;
		case 'T': tcp_delay_ms = atoi(optarg); break;
		case 'r': rl = atof(optarg); break;
		case 'N': hijack = 1; break;
		case 'W': wrong = 1; break;
		case 'B': bogus = 1; break;
		case 'O': noedns = 1; break;
		case 'A': authonly = 1; break;
		case 'E': evil = 1; break;
		case 'Z': nosoa = 1; break;
		case 'R': chaosp = atoi(optarg); break;
		case 'M': rfcbad = 1; break;
		case 'C': slipmod = strtoull(optarg, NULL, 0); break;
		case 'K': slip1mod = strtoull(optarg, NULL, 0); break;
		case 'X': nxmod = strtoull(optarg, NULL, 0); break;
		case 'Y': brokenent = 1; break;
		case 's': rrlslip = 1; break;
		case 'L': lamemod = strtoull(optarg, NULL, 0); break;
		case 'J': lameptrok = 1; break;
		case 'U': tcpdead = 1; break;
		case 'b': bindaddr = optarg; break;
		case 'y': rrlslip1 = 1; break;
		case 'e': rrlmem = 1; break;
		case 'k': {
			char *e;

			tcp_kq = strtoul(optarg, &e, 0);
			tcp_km = *e == ':' ? strtoul(e + 1, NULL, 0) : 0;
			break;
		}
		case 'o': tcp_ooo = 1; break;
		case 'i': tcp_idle_ms = atoi(optarg); break;
		case 'G': notcp = 1; break;
		case 't': tcp_max = atoi(optarg); break;
		case 'm':
			if (inet_pton(AF_INET, optarg, ns2addr) != 1) {
				fprintf(stderr, "mockdns: -m %s: not an IPv4 address\n", optarg);
				return 2;
			}
			break;
		case 'w':
			wfile = fopen(optarg, "a");
			if (!wfile) {
				perror("mockdns: -w");
				return 2;
			}
			break;
		case '2': twoauth = 1; break;
		case 'Q': lameq = strtoull(optarg, NULL, 0); break;
		default: return 2;
		}
	}
	seen = calloc(1 << 24, 1);
	slipseen = calloc(1 << 24, 1);
	lamecnt = calloc(1 << 16, sizeof(*lamecnt));
	dq = calloc(QMAX, sizeof(*dq));
	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	sa.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, bindaddr, &sa.sin_addr) != 1) {
		fprintf(stderr, "mockdns: -b %s: not an IPv4 address\n", bindaddr);
		return 2;
	}
	{
		struct rlimit rlim;

		/* many concurrent TCP connections need many fds */
		if (getrlimit(RLIMIT_NOFILE, &rlim) == 0 && rlim.rlim_cur < MAXC + 64) {
			rlim.rlim_cur = rlim.rlim_max < MAXC + 64 ? rlim.rlim_max : MAXC + 64;
			if (setrlimit(RLIMIT_NOFILE, &rlim))
				perror("mockdns: setrlimit");
		}
	}
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		perror("mockdns: socket");
		return 1;
	}
	if (!notcp) {
		lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
		if (lfd < 0 || setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one))) {
			perror("mockdns: socket");
			return 1;
		}
	}
	{
		int big = 8 << 20;

		/* best effort: the kernel may cap them */
		if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big)) ||
		    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof(big)))
			perror("mockdns: setsockopt buffers");
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) ||
	    (lfd >= 0 && (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) ||
			  listen(lfd, 1024)))) {
		perror("mockdns: bind");
		return 1;
	}
	srand(12345);
	for (int i = 0; i < MB; i++) {
		rxv[i].iov_base = rxb[i];
		rxv[i].iov_len = sizeof(rxb[i]);
		rxm[i].msg_hdr.msg_iov = &rxv[i];
		rxm[i].msg_hdr.msg_iovlen = 1;
		rxm[i].msg_hdr.msg_name = &rxa[i];
		rxm[i].msg_hdr.msg_namelen = sizeof(rxa[i]);
	}
	while (!stop) {
		uint64_t now;
		int tmo;

		tnow = now_us();
		tmo = tcp_prepare(dqh != dqt ? 1 : 50);
		pfd[0] = (struct pollfd){ fd, POLLIN, 0 };
		pfd[1] = (struct pollfd){ tnow < lfd_pause ? -1 : lfd, POLLIN, 0 };
		if (poll(pfd, (nfds_t)(2 + nconn), tmo) < 0 && errno != EINTR) {
			perror("mockdns: poll");
			break;
		}
		now = tnow = now_us();
		while (dqh != dqt && dq[dqh].due <= now) {
			sendto(fd, dq[dqh].pkt, dq[dqh].len, 0,
			       (struct sockaddr *)&dq[dqh].to, sizeof(dq[dqh].to));
			dqh = (dqh + 1) % QMAX;
		}
		tcp_run();
		if (pfd[1].revents & POLLIN)
			tcp_accept(lfd);
		if (rl > 0) {
			tokens += (double)(now - last) * rl / 1e6;
			if (tokens > rl / 10)
				tokens = rl / 10;
		}
		last = now;
		/* batched: one recvmmsg and one sendmmsg per 64 datagrams */
		for (int round = 0; round < 8; round++) {
			int n = recvmmsg(fd, rxm, MB, MSG_DONTWAIT, NULL);

			if (n <= 0)
				break;
			ntx = 0;
			for (int k = 0; k < n; k++) {
				struct q q;
				int a, copies;

				n_rx++;
				rxm[k].msg_hdr.msg_namelen = sizeof(rxa[k]);
				if (parse_q(&q, rxb[k], rxm[k].msg_len))
					continue;
				wlog(q.text);
				if (rl > 0) {
					if (tokens < 1) {
						n_rl++;
						if (rrlmem && (tokens -= 1) < -15 * rl)
							tokens = -15 * rl;
						if (rrlslip1 || (rrlslip && (n_rl & 1))) {
							r_init(&r, &q, 0, false);
							r.b[2] |= 0x02;	/* slip */
							n_tc++;
							memcpy(txb[ntx], r.b, r.n);
							tx_add(ntx++, &rxa[k], r.n);
							if (ntx >= 2 * MB - 2) {
								sendmmsg(fd, txm, (unsigned)ntx, 0);
								ntx = 0;
							}
						}
						continue;
					}
					tokens -= 1;
				}
				if (lossp && rand() % 100 < lossp) {
					n_drop++;
					continue;
				}
				a = answer(&q, &r, false);
				if (a == 1) {
					n_drop++;
					continue;
				}
				if (a == 2)
					n_tc++;
				copies = chaos(&r);
				if (!copies) {
					n_drop++;
					continue;
				}
				if (r.n > 1500)
					r.n = 1500;
				if (copies == 2 && !delay_ms) {
					memcpy(txb[ntx], r.b, r.n);
					tx_add(ntx++, &rxa[k], r.n);
				}
				if (bogus) {
					memcpy(txb[ntx], r.b, r.n);
					if (r.n > 13)
						txb[ntx][13] ^= 0x01;	/* corrupt the name */
					tx_add(ntx++, &rxa[k], r.n);
				}
				n_ans++;
				if (delay_ms) {
					unsigned nt = (dqt + 1) % QMAX;

					if (nt == dqh)
						continue;
					dq[dqt].due = now + (uint64_t)delay_ms * 1000;
					dq[dqt].to = rxa[k];
					dq[dqt].len = (uint16_t)r.n;
					memcpy(dq[dqt].pkt, r.b, r.n);
					dqt = nt;
				} else {
					memcpy(txb[ntx], r.b, r.n);
					tx_add(ntx++, &rxa[k], r.n);
				}
				if (ntx >= 2 * MB - 2) {
					sendmmsg(fd, txm, (unsigned)ntx, 0);
					ntx = 0;
				}
			}
			if (ntx)
				sendmmsg(fd, txm, (unsigned)ntx, 0);
			if (n < MB)
				break;
		}
	}
	tcp_free_all();
	if (wfile && (fflush(wfile) || ferror(wfile) || fclose(wfile)))
		perror("mockdns: -w");
	fprintf(stderr, "mockdns: rx %llu answered %llu dropped %llu ratelimited "
		"%llu tc %llu tcpconn %llu tcp %llu\n", n_rx, n_ans, n_drop, n_rl,
		n_tc, n_tcpconn, n_tcp);
	if (lfd >= 0)
		close(lfd);
	close(fd);
	free(seen);
	free(slipseen);
	free(lamecnt);
	free(dq);
	return 0;
}
