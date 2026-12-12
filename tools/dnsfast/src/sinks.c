// SPDX-License-Identifier: MIT
/*
 * sinks.c - turning replies into output lines (text or JSON Lines).
 *
 * Text output, one record per line, columns separated by TAB:
 *
 *   resolve/brute/gen   owner  TYPE  rdata         (--resp-only: rdata)
 *   ptr                 ip     ptrname
 *   --all adds          name   STATUS              for NXDOMAIN / NODATA
 *
 * JSON Lines use dnsx-style field names: host, ip, resolver, status_code,
 * ttl, timestamp, and one lower-case array per record type.
 *
 * Every name is in RFC 1035 presentation format with \DDD escapes, so no
 * reply can inject a TAB, newline or quote into the output.
 */
#include "app.h"

#include <pthread.h>

struct sink_ctx {
	struct sink k;
	struct opts *o;
	struct wild_table *wt;
	uint64_t wild_dropped;
	bool ptr;
};

/* Append helpers on the emitter scratch buffer (overflow-safe). */
struct ob {
	char *p, *end;
	bool ovf;
};

static void ob_put(struct ob *b, const char *s, size_t n)
{
	if (b->ovf || (size_t)(b->end - b->p) < n + 1) {
		b->ovf = true;
		return;
	}
	memcpy(b->p, s, n);
	b->p += n;
}

static void ob_str(struct ob *b, const char *s)
{
	ob_put(b, s, strlen(s));
}

static void ob_chr(struct ob *b, char c)
{
	ob_put(b, &c, 1);
}

/**
 * format_json_str() - JSON string literal with escapes.
 * @p:   output position
 * @end: end of the output buffer
 * @s:   text
 * @n:   its length
 *
 * Return: new position, or NULL on overflow.
 */
char *format_json_str(char *p, char *end, const char *s, size_t n)
{
	static const char hex[] = "0123456789abcdef";
	size_t i = 0;

	if (p >= end)
		return NULL;
	*p++ = '"';
	while (i < n) {
		size_t j = i;

		/* plain run: printable ASCII except quote and backslash */
		while (j < n && (unsigned char)s[j] >= 0x20 && (unsigned char)s[j] < 0x7f &&
		       s[j] != '"' && s[j] != '\\')
			j++;
		if ((size_t)(end - p) < (j - i) + 8)
			return NULL;
		memcpy(p, s + i, j - i);
		p += j - i;
		if (j == n)
			break;
		unsigned char c = (unsigned char)s[j];

		if (c == '"' || c == '\\') {
			*p++ = '\\';
			*p++ = (char)c;
		} else {
			memcpy(p, "\\u00", 4);
			p[4] = hex[c >> 4];
			p[5] = hex[c & 15];
			p += 6;
		}
		i = j + 1;
	}
	if (p >= end)
		return NULL;
	*p++ = '"';
	return p;
}

/* A string we generated ourselves (status, resolver label, timestamp):
 * known to need no escaping, so it is only quoted. */
static void ob_qstr(struct ob *b, const char *s)
{
	ob_chr(b, '"');
	ob_str(b, s);
	ob_chr(b, '"');
}

static void ob_json(struct ob *b, const char *s, size_t n)
{
	char *q;

	if (b->ovf)
		return;
	q = format_json_str(b->p, b->end - 1, s, n);
	if (!q)
		b->ovf = true;
	else
		b->p = q;
}

/* Decimal without snprintf. Returns length. */
static size_t u64_text(uint64_t v, char *out)
{
	char r[24];
	size_t k = 0, n = 0;

	do {
		r[k++] = (char)('0' + v % 10);
		v /= 10;
	} while (v);
	while (k)
		out[n++] = r[--k];
	return n;
}

/*
 * ISO 8601 UTC with milliseconds. gmtime_r()+strftime() cost ~250 ns, so
 * each thread formats the date part once per second and only patches the
 * milliseconds afterwards.
 */
static void ob_timestamp(struct ob *b)
{
	static __thread char cache[32];
	static __thread time_t cached = -1;
	uint64_t ns = wall_ns();
	time_t t = (time_t)(ns / NSEC_PER_SEC);
	unsigned ms = (unsigned)((ns / NSEC_PER_MSEC) % 1000);
	char ts[32];

	if (t != cached) {
		struct tm tm;

		gmtime_r(&t, &tm);
		strftime(cache, sizeof(cache), "%Y-%m-%dT%H:%M:%S", &tm);
		cached = t;
	}
	memcpy(ts, cache, 19);
	ts[19] = '.';
	ts[20] = (char)('0' + ms / 100);
	ts[21] = (char)('0' + ms / 10 % 10);
	ts[22] = (char)('0' + ms % 10);
	ts[23] = 'Z';
	ts[24] = 0;
	ob_qstr(b, ts);
}

/* ,"rtt_ms":12.3,"ttl":300 */
static void ob_rtt_ttl(struct ob *b, uint64_t rtt_ns, uint32_t ttl)
{
	char t[64];
	uint64_t tenths = (rtt_ns + 50000) / 100000;
	size_t n = 0;

	memcpy(t, ",\"rtt_ms\":", 10);
	n = 10;
	n += u64_text(tenths / 10, t + n);
	t[n++] = '.';
	t[n++] = (char)('0' + tenths % 10);
	memcpy(t + n, ",\"ttl\":", 7);
	n += 7;
	n += u64_text(ttl, t + n);
	ob_put(b, t, n);
}

static void lower_ascii(char *s)
{
	for (; *s; s++)
		if ((unsigned char)(*s - 'A') < 26)
			*s |= 0x20;
}

static const struct opts *c_opts(struct sink *k);

/* --rcode: is this status (or loss reason) one the user asked for? */
static bool rcode_wanted(const struct opts *o, const char *status)
{
	for (int i = 0; i < o->nrcodes; i++)
		if (!strcasecmp(o->rcodes[i], status))
			return true;
	return false;
}

static const char *status_of(const struct dns_msg *m, uint16_t qtype,
			     char rb[16])
{
	if (m->rcode == DNS_R_NOERROR) {
		for (unsigned i = 0; i < m->nan; i++)
			if (dns_type_answers(m->rr[i].type, qtype))
				return "NOERROR";
		return "NODATA";
	}
	return dns_rcode_name(m->rcode, rb);
}

/* Presentation text of one rdata: 64 KiB TXT sets fit, \DDD escapes too. */
#define RDATA_TEXT_MAX	16384

static bool g_warned_trunc;

/* Say once per run that a reply did not fit and records were left out. */
static void warn_trunc(const char *what)
{
	if (!__atomic_exchange_n(&g_warned_trunc, true, __ATOMIC_RELAXED))
		pr_warn("a reply had more %s than fit in one output line; "
			"the rest of that reply was left out", what);
}

/*
 * JSON: arrays per record type, in order of first appearance. The arrays
 * are written into a window that keeps 256 bytes free for the fields that
 * follow, so a huge reply gives a shorter but valid line with
 * "truncated":true instead of no line at all.
 */
static void json_answers(struct ob *b, const struct dns_msg *m)
{
	struct ob a = { b->p, b->end - 256, b->ovf };
	uint16_t seen[16];
	int ns = 0;
	bool trunc = m->over > 0;

	if (a.end < a.p)
		a.ovf = true;
	for (unsigned i = 0; i < m->nan && ns < 16 && !trunc && !a.ovf; i++) {
		uint16_t ty = m->rr[i].type;
		bool dup = false;
		char tb[16], key[16];

		for (int k = 0; k < ns; k++)
			dup |= seen[k] == ty;
		if (dup)
			continue;
		seen[ns++] = ty;
		snprintf(key, sizeof(key), "%s", dns_type_name(ty, tb));
		lower_ascii(key);
		ob_str(&a, ",\"");
		ob_str(&a, key);
		ob_str(&a, "\":[");
		for (unsigned j = i, first = 1; j < m->nan && !a.ovf; j++) {
			char data[RDATA_TEXT_MAX];
			char *mark = a.p;
			int dl;

			if (m->rr[j].type != ty)
				continue;
			dl = dns_rdata_text(m, &m->rr[j], data, sizeof(data));
			if (dl < 0) {
				trunc = true;
				continue;
			}
			if (!first)
				ob_chr(&a, ',');
			ob_json(&a, data, (size_t)dl);
			if (a.ovf) {		/* roll back the item that did not fit */
				a.p = mark;
				a.ovf = false;
				trunc = true;
				break;
			}
			first = 0;
		}
		a.end = b->end - 64;	/* room for "]" even after a roll-back */
		ob_chr(&a, ']');
		a.end = b->end - 256;
	}
	b->p = a.p;
	b->ovf |= a.ovf;
	if (trunc) {
		ob_str(b, ",\"truncated\":true");
		warn_trunc("records");
	}
}

static uint32_t min_ttl(const struct dns_msg *m)
{
	uint32_t t = UINT32_MAX;

	for (unsigned i = 0; i < m->nan; i++)
		t = MIN(t, m->rr[i].ttl);
	return t == UINT32_MAX ? 0 : t;
}

static void names_result(struct sink *k, struct emitter *em,
			 const struct task *t, const struct dns_msg *m,
			 uint32_t srv, uint64_t rtt)
{
	struct sink_ctx *c = container_of(k, struct sink_ctx, k);
	struct opts *o = c->o;
	struct emit_buf *eb = emitter_scratch(em);
	struct ob b = { eb->out, eb->out + sizeof(eb->out), false };
	char name[1024], rb[16], tb[16];
	const char *status = status_of(m, t->qtype, rb);
	bool has_data = strcmp(status, "NOERROR") == 0;
	int nl;

	nl = dns_wire_to_text(t->qname, name, sizeof(name));
	if (nl < 0)
		nl = 0;
	if (o->nrcodes && !rcode_wanted(o, status)) {
		emit(em, t, NULL, 0, NULL, 0);
		return;
	}
	if (has_data && c->wt) {
		const struct wild_zone *z = wild_find(c->wt, t->qname, t->qlen);

		if (z && z->wildcard && wild_hit(z, m)) {
			__atomic_fetch_add(&c->wild_dropped, 1, __ATOMIC_RELAXED);
			emit(em, t, NULL, 0, NULL, 0);
			return;
		}
	}
	if (!has_data && !o->all && !o->nrcodes) {
		emit(em, t, NULL, 0, NULL, 0);
		return;
	}
	if (o->names_only) {
		/*
		 * massdns -o L / dnsx default: just the name that resolved.
		 * With --rcode, the names whose status was asked for (e.g. the
		 * NXDOMAIN names behind dangling CNAMEs).
		 */
		if (has_data || o->nrcodes) {
			ob_put(&b, name, (size_t)nl);
			ob_chr(&b, '\n');
		}
		emit(em, t, eb->out, b.ovf ? 0 : (size_t)(b.p - eb->out), NULL, 0);
		return;
	}
	if (o->json) {
		ob_str(&b, "{\"host\":");
		ob_json(&b, name, (size_t)nl);
		ob_str(&b, ",\"type\":");
		ob_qstr(&b, dns_type_name(t->qtype, tb));
		ob_str(&b, ",\"status_code\":");
		ob_qstr(&b, status);
		ob_str(&b, ",\"resolver\":");
		ob_qstr(&b, g_srv.s[srv].label);
		ob_rtt_ttl(&b, rtt, min_ttl(m));
		json_answers(&b, m);
		ob_str(&b, ",\"timestamp\":");
		ob_timestamp(&b);
		ob_str(&b, "}\n");
	} else if (!has_data) {
		ob_put(&b, name, (size_t)nl);
		ob_chr(&b, '\t');
		ob_str(&b, status);
		ob_chr(&b, '\n');
	} else {
		for (unsigned i = 0; i < m->nan; i++) {
			const struct dns_rr *rr = &m->rr[i];
			char data[RDATA_TEXT_MAX];
			int dl = dns_rdata_text(m, rr, data, sizeof(data));

			if (dl < 0) {
				warn_trunc("record text");
				continue;
			}
			if (!o->resp_only) {
				uint8_t ow[WIRE_BUF];
				char owner[1024];
				int ol = -1;

				if (dns_name_expand(m->buf, m->len, rr->name_off, ow) > 0)
					ol = dns_wire_to_text(ow, owner, sizeof(owner));
				if (ol < 0) {
					memcpy(owner, name, (size_t)nl);
					ol = nl;
				}
				ob_put(&b, owner, (size_t)ol);
				ob_chr(&b, '\t');
				ob_str(&b, dns_type_name(rr->type, tb));
				ob_chr(&b, '\t');
			}
			ob_put(&b, data, (size_t)dl);
			ob_chr(&b, '\n');
		}
	}
	if (b.ovf || m->over) {
		warn_trunc("records");
	}
	if (b.ovf) {
		/* drop the incomplete tail, keep whole lines */
		char *nlp = memrchr(eb->out, '\n', (size_t)(b.p - eb->out));

		b.p = nlp ? nlp + 1 : eb->out;
	}
	emit(em, t, eb->out, (size_t)(b.p - eb->out), NULL, 0);
}

static void names_lost(struct sink *k, struct emitter *em, const struct task *t,
		       const char *reason)
{
	struct emit_buf *eb = emitter_scratch(em);
	char name[1024], tb[16];
	int nl = dns_wire_to_text(t->qname, name, sizeof(name));
	int n;

	if (nl < 0)
		nl = 0;
	n = snprintf(eb->lost, sizeof(eb->lost), "%.*s\t%s\t%s\n", nl, name,
		     dns_type_name(t->qtype, tb), reason);
	n = MIN(n, (int)sizeof(eb->lost) - 1);
	if (rcode_wanted(c_opts(k), reason)) {
		/* --rcode SERVFAIL,REFUSED,TIMEOUT also prints final failures */
		struct ob b = { eb->out, eb->out + sizeof(eb->out), false };
		char up[16];
		size_t i;

		for (i = 0; reason[i] && i < sizeof(up) - 1; i++)
			up[i] = (char)((unsigned char)(reason[i] - 'a') < 26 ?
				       reason[i] - 32 : reason[i]);
		up[i] = 0;
		if (c_opts(k)->json) {
			ob_str(&b, "{\"host\":");
			ob_json(&b, name, (size_t)nl);
			ob_str(&b, ",\"type\":");
			ob_qstr(&b, dns_type_name(t->qtype, tb));
			ob_str(&b, ",\"status_code\":");
			ob_qstr(&b, up);
			ob_str(&b, "}\n");
		} else if (c_opts(k)->names_only) {
			ob_put(&b, name, (size_t)nl);
			ob_chr(&b, '\n');
		} else {
			ob_put(&b, name, (size_t)nl);
			ob_chr(&b, '\t');
			ob_str(&b, up);
			ob_chr(&b, '\n');
		}
		emit(em, t, eb->out, b.ovf ? 0 : (size_t)(b.p - eb->out),
		     eb->lost, (size_t)n);
		return;
	}
	emit(em, t, NULL, 0, eb->lost, (size_t)n);
}

static void ptr_format(struct sink *k, struct emitter *em, const struct task *t,
		       const struct dns_msg *m, const char *label, uint64_t rtt)
{
	struct sink_ctx *c = container_of(k, struct sink_ctx, k);
	struct opts *o = c->o;
	struct emit_buf *eb = emitter_scratch(em);
	struct ob b = { eb->out, eb->out + sizeof(eb->out), false };
	char ip[16], rb[16];
	const char *status = status_of(m, DNS_T_PTR, rb);
	int il = ip4_text(t->ip, ip), printed = 0;

	if (o->nrcodes && !rcode_wanted(o, status)) {
		emit(em, t, NULL, 0, NULL, 0);
		return;
	}

	if (o->names_only && !o->json) {
		/* only the PTR names, one per line */
		for (unsigned i = 0; i < m->nan; i++) {
			char data[1024];
			int dl;

			if (m->rr[i].type != DNS_T_PTR)
				continue;
			dl = dns_rdata_text(m, &m->rr[i], data, sizeof(data));
			if (dl < 0 || (o->have_re && regexec(&o->re, data, 0, NULL, 0)))
				continue;
			ob_put(&b, data, (size_t)dl);
			ob_chr(&b, '\n');
		}
		emit(em, t, eb->out, b.ovf ? 0 : (size_t)(b.p - eb->out), NULL, 0);
		return;
	}
	if (o->json) {
		int first = 1;

		ob_str(&b, "{\"ip\":");
		ob_qstr(&b, ip);
		ob_str(&b, ",\"status_code\":");
		ob_qstr(&b, status);
		ob_str(&b, ",\"resolver\":");
		ob_qstr(&b, label);
		ob_rtt_ttl(&b, rtt, min_ttl(m));
		ob_str(&b, ",\"ptr\":[");
		for (unsigned i = 0; i < m->nan; i++) {
			char data[1024];
			int dl;

			if (m->rr[i].type != DNS_T_PTR)
				continue;
			dl = dns_rdata_text(m, &m->rr[i], data, sizeof(data));
			if (dl < 0 || (o->have_re && regexec(&o->re, data, 0, NULL, 0)))
				continue;
			if (!first)
				ob_chr(&b, ',');
			ob_json(&b, data, (size_t)dl);
			first = 0;
			printed++;
		}
		ob_str(&b, "],\"timestamp\":");
		ob_timestamp(&b);
		ob_str(&b, "}\n");
		if (!printed && !o->all && !o->nrcodes)
			b.p = eb->out;
	} else {
		for (unsigned i = 0; i < m->nan; i++) {
			char data[1024];
			int dl;

			if (m->rr[i].type != DNS_T_PTR)
				continue;
			dl = dns_rdata_text(m, &m->rr[i], data, sizeof(data));
			if (dl < 0 || (o->have_re && regexec(&o->re, data, 0, NULL, 0)))
				continue;
			ob_put(&b, ip, (size_t)il);
			ob_chr(&b, '\t');
			ob_put(&b, data, (size_t)dl);
			ob_chr(&b, '\n');
			printed++;
		}
		if (!printed && (o->all || o->nrcodes)) {
			ob_put(&b, ip, (size_t)il);
			ob_chr(&b, '\t');
			ob_str(&b, status);
			ob_chr(&b, '\n');
		}
	}
	if (b.ovf)
		b.p = eb->out;
	emit(em, t, eb->out, (size_t)(b.p - eb->out), NULL, 0);
}

static void ptr_result(struct sink *k, struct emitter *em, const struct task *t,
		       const struct dns_msg *m, uint32_t srv, uint64_t rtt)
{
	ptr_format(k, em, t, m, g_srv.s[srv].label, rtt);
}

/* Not asked: its /24 is NXDOMAIN (RFC 8020). Printed like an NXDOMAIN. */
static void ptr_skipped(struct sink *k, struct emitter *em, const struct task *t)
{
	static const struct dns_msg nx = { .rcode = DNS_R_NXDOMAIN };

	ptr_format(k, em, t, &nx, "nx-cut", 0);
}

static void ptr_lost(struct sink *k, struct emitter *em, const struct task *t,
		     const char *reason)
{
	struct emit_buf *eb = emitter_scratch(em);
	char ip[16];
	int n;

	ip4_text(t->ip, ip);
	n = snprintf(eb->lost, sizeof(eb->lost), "%s\t%s\n", ip, reason);
	if (rcode_wanted(c_opts(k), reason)) {
		char line[64];
		int l = snprintf(line, sizeof(line), c_opts(k)->json ?
				 "{\"ip\":\"%s\",\"status_code\":\"%s\"}\n" : "%s\t%s\n",
				 ip, reason);

		emit(em, t, line, (size_t)l, eb->lost, (size_t)n);
		return;
	}
	emit(em, t, NULL, 0, eb->lost, (size_t)n);
}

static const struct opts *c_opts(struct sink *k)
{
	return container_of(k, struct sink_ctx, k)->o;
}

struct sink *sink_names_new(struct opts *o, struct writer *w,
			    struct wild_table *wt)
{
	struct sink_ctx *c = xcalloc(1, sizeof(*c));

	c->o = o;
	c->wt = wt;
	c->k.result = names_result;
	c->k.lost = names_lost;
	c->k.writer = w;
	return &c->k;
}

struct sink *sink_ptr_new(struct opts *o, struct writer *w)
{
	struct sink_ctx *c = xcalloc(1, sizeof(*c));

	c->o = o;
	c->ptr = true;
	c->k.result = ptr_result;
	c->k.lost = ptr_lost;
	c->k.skipped = ptr_skipped;
	c->k.writer = w;
	return &c->k;
}

uint64_t sink_wild_dropped(struct sink *k)
{
	return __atomic_load_n(&container_of(k, struct sink_ctx, k)->wild_dropped,
			       __ATOMIC_RELAXED);
}

void sink_free(struct sink *k)
{
	free(container_of(k, struct sink_ctx, k));
}
