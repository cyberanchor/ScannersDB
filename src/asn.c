// SPDX-License-Identifier: MIT
/*
 * asn.c - ASN -> IPv4 prefixes from public routing and IRR sources.
 *
 * Sources (no API keys, no accounts):
 *
 *   ripestat  stat.ripe.net announced-prefixes (HTTPS, JSON): what BGP
 *             collectors actually see announced; the most accurate.
 *   radb      whois.radb.net, IRRd "!gASn": route objects in RADB and the
 *             registries it mirrors (may include stale objects).
 *   ntt       rr.ntt.net, IRRd "!gASn": the NTT IRR, a second opinion.
 *   ripe      whois.ripe.net "-i origin": RIPE region route objects.
 *
 * --merge first (default) takes the first source in --sources order that
 * returned at least one prefix, so a dead or rate-limited source simply
 * falls through to the next; --merge union combines all of them.
 * Only IPv4 is reported.
 */
#include "app.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef DNSFAST_NO_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

#define NET_MAX_BODY	(64u << 20)

struct buf {
	char *p;
	size_t n, cap;
};

static int buf_add(struct buf *b, const void *d, size_t n)
{
	if (b->n + n + 1 > NET_MAX_BODY)
		return -1;
	if (b->n + n + 1 > b->cap) {
		b->cap = MAX(b->cap * 2, b->n + n + 1 + 65536);
		b->p = xrealloc(b->p, b->cap);
	}
	memcpy(b->p + b->n, d, n);
	b->n += n;
	b->p[b->n] = 0;
	return 0;
}

/* IPv4 only (AF_INET), connect with a timeout, then blocking I/O with
 * SO_RCVTIMEO/SO_SNDTIMEO so a stalled server cannot hang the program. */
static int tcp_connect(const char *host, const char *port, int timeout_ms)
{
	struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM };
	struct addrinfo *res, *ai;
	int fd = -1, e;

	e = getaddrinfo(host, port, &hints, &res);
	if (e) {
		pr_warn("%s: %s", host, gai_strerror(e));
		return -1;
	}
	for (ai = res; ai; ai = ai->ai_next) {
		struct pollfd p;
		struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
		int err = 0;
		socklen_t el = sizeof(err);

		fd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0)
			continue;
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) && errno != EINPROGRESS)
			goto next;
		p.fd = fd;
		p.events = POLLOUT;
		if (poll(&p, 1, timeout_ms) != 1 ||
		    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) || err)
			goto next;
		fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		break;
next:
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0)
		pr_warn("%s:%s: cannot connect", host, port);
	return fd;
}

static int whois(const char *host, const char *query, int timeout_ms,
		 struct buf *out)
{
	int fd = tcp_connect(host, "43", timeout_ms);
	size_t ql = strlen(query);
	char tmp[16384];
	ssize_t r;

	if (fd < 0)
		return -1;
	if (write(fd, query, ql) != (ssize_t)ql) {
		close(fd);
		return -1;
	}
	while ((r = read(fd, tmp, sizeof(tmp))) > 0)
		if (buf_add(out, tmp, (size_t)r)) {
			close(fd);
			return -1;
		}
	close(fd);
	if (r < 0) {
		pr_warn("%s: read: %s", host, strerror(errno));
		return -1;
	}
	return 0;
}

#ifndef DNSFAST_NO_TLS
/* Decode Transfer-Encoding: chunked in place. Return new length or -1. */
static long dechunk(char *p, size_t n)
{
	size_t in = 0, outp = 0;

	for (;;) {
		char *end;
		unsigned long len;

		if (in >= n)
			return -1;
		len = strtoul(p + in, &end, 16);
		if (end == p + in)
			return -1;
		char *nl = memchr(end, '\n', n - (size_t)(end - p));

		if (!nl)
			return -1;
		in = (size_t)(nl - p) + 1;
		if (len == 0)
			return (long)outp;
		if (len > n - in)	/* not in + len: a huge len would wrap */
			return -1;
		memmove(p + outp, p + in, len);
		outp += len;
		in += len;
		if (in < n && p[in] == '\r')
			in++;
		if (in < n && p[in] == '\n')
			in++;
	}
}

/**
 * https_get() - GET https://@host@path with certificate and host name
 *               verification against the system trust store.
 * @host:       server
 * @path:       path and query
 * @timeout_ms: connect and per-read timeout
 * @body:       out: response body (status must be 200)
 *
 * Return: 0 or -1.
 */
static int https_get(const char *host, const char *path, int timeout_ms,
		     struct buf *body)
{
	SSL_CTX *ctx = NULL;
	SSL *ssl = NULL;
	struct buf raw = { 0 };
	char req[1024], tmp[16384];
	int fd = -1, rc = -1, r, status;
	char *hdr_end;

	ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx)
		goto out;
	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	if (SSL_CTX_set_default_verify_paths(ctx) != 1)
		goto out;
	fd = tcp_connect(host, "443", timeout_ms);
	if (fd < 0)
		goto out;
	ssl = SSL_new(ctx);
	if (!ssl || SSL_set_tlsext_host_name(ssl, host) != 1 ||
	    SSL_set1_host(ssl, host) != 1 || SSL_set_fd(ssl, fd) != 1)
		goto out;
	if (SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK) {
		pr_warn("%s: TLS handshake or certificate verification failed", host);
		goto out;
	}
	snprintf(req, sizeof(req),
		 "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: dnsfast/" DNSFAST_VERSION
		 "\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
		 path, host);
	if (SSL_write(ssl, req, (int)strlen(req)) <= 0)
		goto out;
	while ((r = SSL_read(ssl, tmp, sizeof(tmp))) > 0)
		if (buf_add(&raw, tmp, (size_t)r))
			goto out;
	if (!raw.n || sscanf(raw.p, "HTTP/%*s %d", &status) != 1) {
		pr_warn("%s: no HTTP response", host);
		goto out;
	}
	if (status != 200) {
		pr_warn("%s%s: HTTP %d", host, path, status);
		goto out;
	}
	hdr_end = strstr(raw.p, "\r\n\r\n");
	if (!hdr_end)
		goto out;
	*hdr_end = 0;
	{
		char *bodyp = hdr_end + 4;
		size_t bl = raw.n - (size_t)(bodyp - raw.p);

		if (strcasestr(raw.p, "transfer-encoding: chunked")) {
			long dl = dechunk(bodyp, bl);

			if (dl < 0) {
				pr_warn("%s: bad chunked encoding", host);
				goto out;
			}
			bl = (size_t)dl;
		}
		if (buf_add(body, bodyp, bl))
			goto out;
	}
	rc = 0;
out:
	if (rc && ERR_peek_error())
		ERR_clear_error();
	if (ssl) {
		SSL_shutdown(ssl);
		SSL_free(ssl);
	}
	if (fd >= 0)
		close(fd);
	SSL_CTX_free(ctx);
	free(raw.p);
	return rc;
}
#endif

/* ---------------------------------------------------------------------- */
/* Parsers                                                                */
/* ---------------------------------------------------------------------- */

static int add_prefix_text(struct cidr_set *s, const char *p, size_t n)
{
	struct range r;

	if (memchr(p, ':', n))
		return 0;	/* IPv6: not wanted */
	if (!memchr(p, '/', n) || cidr_parse(p, n, &r))
		return 0;
	cidr_add(s, r.lo, r.hi);
	return 1;
}

static int parse_ripestat(const char *j, struct cidr_set *s)
{
	int n = 0;
	const char *p = j;

	while ((p = strstr(p, "\"prefix\""))) {
		const char *q;

		p += 8;
		while (*p == ' ' || *p == ':' || *p == '\t')
			p++;
		if (*p != '"')
			continue;
		q = strchr(++p, '"');
		if (!q)
			break;
		n += add_prefix_text(s, p, (size_t)(q - p));
		p = q + 1;
	}
	return n;
}

/* IRRd: "A<len>\n<data>\nC\n", "C\n" (empty), "D\n" (not found), "F ..." */
static int parse_irrd(const char *t, struct cidr_set *s)
{
	int n = 0;
	const char *p;

	if (*t == 'C' || *t == 'D')
		return 0;
	if (*t != 'A') {
		pr_warn("IRR error: %.80s", t);
		return -1;
	}
	p = strchr(t, '\n');
	if (!p)
		return -1;
	for (p++; *p && *p != '\n';) {
		size_t l = strcspn(p, " \n");

		n += add_prefix_text(s, p, l);
		p += l;
		while (*p == ' ')
			p++;
	}
	return n;
}

static int parse_ripe_whois(const char *t, struct cidr_set *s)
{
	int n = 0;

	for (const char *p = t; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : NULL) {
		if (strncmp(p, "route:", 6) == 0) {
			const char *v = p + 6;
			size_t l;

			while (*v == ' ' || *v == '\t')
				v++;
			l = strcspn(v, " \t\r\n");
			n += add_prefix_text(s, v, l);
		}
	}
	return n;
}

/* ---------------------------------------------------------------------- */
/* Command                                                                */
/* ---------------------------------------------------------------------- */

static int fetch_source(const char *src, unsigned long asn, int timeout_ms,
			struct cidr_set *s)
{
	struct buf b = { 0 };
	char q[128];
	int n = -1;

	if (strcmp(src, "ripestat") == 0) {
#ifndef DNSFAST_NO_TLS
		snprintf(q, sizeof(q),
			 "/data/announced-prefixes/data.json?resource=AS%lu", asn);
		if (!https_get("stat.ripe.net", q, timeout_ms, &b))
			n = parse_ripestat(b.p, s);
#else
		pr_warn("ripestat: built without TLS (NO_TLS=1)");
#endif
	} else if (strcmp(src, "radb") == 0 || strcmp(src, "ntt") == 0) {
		snprintf(q, sizeof(q), "!gAS%lu\n", asn);
		if (!whois(strcmp(src, "radb") == 0 ? "whois.radb.net" : "rr.ntt.net",
			   q, timeout_ms, &b))
			n = parse_irrd(b.p ? b.p : "", s);
	} else if (strcmp(src, "ripe") == 0) {
		snprintf(q, sizeof(q), "-K -r -T route -i origin AS%lu\r\n", asn);
		if (!whois("whois.ripe.net", q, timeout_ms, &b))
			n = parse_ripe_whois(b.p ? b.p : "", s);
	} else {
		pr_err("unknown source '%s' (ripestat, radb, ntt, ripe)", src);
		n = -2;
	}
	free(b.p);
	return n;
}

static void print_prefix(uint32_t base, int plen, void *ctx)
{
	char ip[16];

	ip4_text(base, ip);
	fprintf(ctx, "%s/%d\n", ip, plen);
}

static int cmp_range(const void *a, const void *b)
{
	const struct range *x = a, *y = b;

	if (x->lo != y->lo)
		return x->lo < y->lo ? -1 : 1;
	return x->hi > y->hi ? -1 : x->hi < y->hi;	/* wider first */
}

int cmd_asn(struct opts *o)
{
	struct cidr_set all;
	FILE *f = stdout;
	bool unite = o->merge && strcmp(o->merge, "union") == 0;
	int failed_asns = 0;

	if (!o->ninputs) {
		pr_err("asn needs at least one AS number, e.g. dnsfast asn AS63949");
		return 1;
	}
	if (o->merge && !unite && strcmp(o->merge, "first")) {
		pr_err("--merge is 'first' or 'union'");
		return 1;
	}
	cidr_init(&all);
	for (int i = 0; i < o->ninputs; i++) {
		const char *a = o->inputs[i];
		char *end, *copy, *save = NULL;
		unsigned long asn;
		int got_any = 0;

		if (!strncasecmp(a, "AS", 2))
			a += 2;
		asn = strtoul(a, &end, 10);
		if (*end || end == a || asn == 0 || asn > 4294967295UL) {
			pr_err("'%s' is not an AS number", o->inputs[i]);
			return 1;
		}
		copy = xstrdup(o->sources);
		for (char *src = strtok_r(copy, ",", &save); src;
		     src = strtok_r(NULL, ",", &save)) {
			struct cidr_set one;
			int n = -1;

			cidr_init(&one);
			for (int attempt = 0; attempt < 3 && n < 0; attempt++) {
				if (attempt)
					sleep((unsigned)attempt);
				n = fetch_source(src, asn, o->net_timeout, &one);
				if (n == -2)
					break;
			}
			if (n == -2) {
				free(copy);
				return 1;
			}
			if (n < 0)
				pr_warn("AS%lu: %s failed after 3 attempts", asn, src);
			else
				pr_info("AS%lu: %s returned %d IPv4 prefixes", asn, src, n);
			for (size_t k = 0; n > 0 && k < one.n; k++)
				cidr_add(&all, one.r[k].lo, one.r[k].hi);
			cidr_free(&one);
			if (n > 0) {
				got_any = 1;
				if (!unite)
					break;
			}
		}
		free(copy);
		if (!got_any) {
			pr_warn("AS%lu: no source returned any IPv4 prefix", asn);
			failed_asns++;
		}
	}
	if (o->out && strcmp(o->out, "-") && !(f = fopen(o->out, "w"))) {
		pr_err("%s: %s", o->out, strerror(errno));
		return 1;
	}
	if (o->aggregate) {
		cidr_normalize(&all);
		for (size_t i = 0; i < all.n; i++)
			cidr_aggregate_range(all.r[i].lo, all.r[i].hi, print_prefix, f);
	} else {
		/* every distinct prefix as published (more-specifics kept) */
		qsort(all.r, all.n, sizeof(*all.r), cmp_range);
		for (size_t i = 0; i < all.n; i++) {
			if (i && all.r[i].lo == all.r[i - 1].lo &&
			    all.r[i].hi == all.r[i - 1].hi)
				continue;
			cidr_aggregate_range(all.r[i].lo, all.r[i].hi, print_prefix, f);
		}
	}
	if (f != stdout && fclose(f)) {
		pr_err("%s: %s", o->out, strerror(errno));
		return 1;
	}
	cidr_free(&all);
	return failed_asns ? 2 : 0;
}

/**
 * asn_parse_test() - run one parser on a server reply (for tests/fuzz.c).
 * @kind: 0 HTTP chunked decoding, 1 RIPEstat JSON, 2 IRRd, 3 RIPE whois
 * @buf:  reply, NUL-terminated at @n (chunked decoding works in place)
 * @n:    its length
 * @s:    prefixes found are added here
 *
 * Return: what the parser returns (decoded length for @kind 0).
 */
long asn_parse_test(int kind, char *buf, size_t n, struct cidr_set *s)
{
	switch (kind) {
#ifndef DNSFAST_NO_TLS
	case 0:
		return dechunk(buf, n);
#endif
	case 1:
		return parse_ripestat(buf, s);
	case 2:
		return parse_irrd(buf, s);
	case 3:
		return parse_ripe_whois(buf, s);
	}
	return -1;
}
