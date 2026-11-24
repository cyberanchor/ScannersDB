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

	if (p >= end)
		return NULL;
	*p++ = '"';
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (end - p < 7)
			return NULL;
		if (c == '"' || c == '\\') {
			*p++ = '\\';
			*p++ = (char)c;
		} else if (c < 0x20 || c >= 0x7f) {
			*p++ = '\\';
			*p++ = 'u';
			*p++ = '0';
			*p++ = '0';
			*p++ = hex[c >> 4];
			*p++ = hex[c & 15];
		} else {
			*p++ = (char)c;
		}
	}
	if (p >= end)
		return NULL;
	*p++ = '"';
	return p;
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

static void ob_timestamp(struct ob *b)
{
	char ts[40];
	uint64_t ns = wall_ns();
	time_t t = (time_t)(ns / NSEC_PER_SEC);
	struct tm tm;
	size_t n;

	gmtime_r(&t, &tm);
	n = strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
	snprintf(ts + n, sizeof(ts) - n, ".%03uZ",
		 (unsigned)((ns / NSEC_PER_MSEC) % 1000));
	ob_json(b, ts, strlen(ts));
}

static void lower_ascii(char *s)
{
	for (; *s; s++)
		if ((unsigned char)(*s - 'A') < 26)
			*s |= 0x20;
}

static const char *status_of(const struct dns_msg *m, uint16_t qtype,
			     char rb[16])
{
	if (m->rcode == DNS_R_NOERROR) {
		for (unsigned i = 0; i < m->nan; i++)
			if (m->rr[i].type == qtype)
				return "NOERROR";
		return "NODATA";
	}
	return dns_rcode_name(m->rcode, rb);
}

/* JSON: arrays per record type, in order of first appearance. */
static void json_answers(struct ob *b, const struct dns_msg *m)
{
	uint16_t seen[16];
	int ns = 0;

	for (unsigned i = 0; i < m->nan && ns < 16; i++) {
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
		ob_str(b, ",\"");
		ob_str(b, key);
		ob_str(b, "\":[");
		for (unsigned j = i, first = 1; j < m->nan; j++) {
			char data[4096];
			int dl;

			if (m->rr[j].type != ty)
				continue;
			dl = dns_rdata_text(m, &m->rr[j], data, sizeof(data));
			if (dl < 0)
				continue;
			if (!first)
				ob_chr(b, ',');
			ob_json(b, data, (size_t)dl);
			first = 0;
		}
		ob_chr(b, ']');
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
	if (has_data && c->wt) {
		const struct wild_zone *z = wild_find(c->wt, t->qname, t->qlen);

		if (z && z->wildcard && wild_hit(z, m)) {
			__atomic_fetch_add(&c->wild_dropped, 1, __ATOMIC_RELAXED);
			emit(em, t, NULL, 0, NULL, 0);
			return;
		}
	}
	if (!has_data && !o->all) {
		emit(em, t, NULL, 0, NULL, 0);
		return;
	}
	if (o->json) {
		char num[64];

		ob_str(&b, "{\"host\":");
		ob_json(&b, name, (size_t)nl);
		ob_str(&b, ",\"type\":");
		ob_json(&b, dns_type_name(t->qtype, tb), strlen(dns_type_name(t->qtype, tb)));
		ob_str(&b, ",\"status_code\":");
		ob_json(&b, status, strlen(status));
		ob_str(&b, ",\"resolver\":");
		ob_json(&b, g_srv.s[srv].label, strlen(g_srv.s[srv].label));
		snprintf(num, sizeof(num), ",\"rtt_ms\":%.1f,\"ttl\":%u",
			 (double)rtt / 1e6, min_ttl(m));
		ob_str(&b, num);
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
			char data[4096];
			int dl = dns_rdata_text(m, rr, data, sizeof(data));

			if (dl < 0)
				continue;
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
	emit(em, t, NULL, 0, eb->lost, (size_t)MIN(n, (int)sizeof(eb->lost) - 1));
}

static void ptr_result(struct sink *k, struct emitter *em, const struct task *t,
		       const struct dns_msg *m, uint32_t srv, uint64_t rtt)
{
	struct sink_ctx *c = container_of(k, struct sink_ctx, k);
	struct opts *o = c->o;
	struct emit_buf *eb = emitter_scratch(em);
	struct ob b = { eb->out, eb->out + sizeof(eb->out), false };
	char ip[16], rb[16];
	const char *status = status_of(m, DNS_T_PTR, rb);
	int il = ip4_text(t->ip, ip), printed = 0;

	if (o->json) {
		char num[64];
		int first = 1;

		ob_str(&b, "{\"ip\":");
		ob_json(&b, ip, (size_t)il);
		ob_str(&b, ",\"status_code\":");
		ob_json(&b, status, strlen(status));
		ob_str(&b, ",\"resolver\":");
		ob_json(&b, g_srv.s[srv].label, strlen(g_srv.s[srv].label));
		snprintf(num, sizeof(num), ",\"rtt_ms\":%.1f,\"ttl\":%u",
			 (double)rtt / 1e6, min_ttl(m));
		ob_str(&b, num);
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
		if (!printed && !o->all)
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
		if (!printed && o->all) {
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

static void ptr_lost(struct sink *k, struct emitter *em, const struct task *t,
		     const char *reason)
{
	struct emit_buf *eb = emitter_scratch(em);
	char ip[16];
	int n;

	ip4_text(t->ip, ip);
	n = snprintf(eb->lost, sizeof(eb->lost), "%s\t%s\n", ip, reason);
	emit(em, t, NULL, 0, eb->lost, (size_t)n);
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
