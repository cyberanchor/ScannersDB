// SPDX-License-Identifier: MIT
/*
 * authns.c - find the authoritative servers of every /24 reverse zone.
 *
 * PTR sweeps through public resolvers are limited by their rate limits and
 * terms of use, and see cached (possibly stale) data. Asking the reverse
 * zone's own servers (RD=0) avoids both. The discovery runs three short
 * engine phases through the recursive resolvers:
 *
 *   1. NS c.b.a.in-addr.arpa for every /24: either NS records (the /24 is
 *      a zone of its own) or a SOA in the authority section naming the
 *      enclosing zone (typically the /16 or the provider's aggregate).
 *   2. NS of every enclosing zone found in step 1.
 *   3. A of every NS host name.
 *
 * Each distinct list of NS addresses becomes a server set; every /24 maps
 * to its set. A /24 without usable servers maps to set 0 (recursive), and
 * at query time a referral, REFUSED, timeout or RFC 2317 CNAME from an
 * authoritative server falls back to the recursive set as well, so the
 * mode never loses an answer the recursive path would have found.
 *
 * A /24 whose NS query is NXDOMAIN (no records in the answer, so no CNAME
 * chain) does not exist, and by RFC 8020 neither does any name under it:
 * its addresses are not asked at all (in a 0.0.0.0/0 sweep ~40 % of all
 * /24s), except 1 in --nx-audit N, which checks the server keeps to that
 * rule (some answer NXDOMAIN for empty non-terminals, RFC 8020 section 4).
 *
 * A /24 whose NS query got no answer after every retry (SERVFAIL, timeout:
 * a lame or unreachable delegation) gets one more chance, a PTR probe of
 * one of its addresses (step 4, authns-probe). If that fails too, the /24
 * is lame: its addresses go to the lost file as "lame" without a query
 * (whole /8s answer nothing, and each of their addresses cost 7 resolver
 * queries per pass), except 1 in --lame-audit N, which checks the verdict.
 */
#include "app.h"

#include <arpa/inet.h>
#include <pthread.h>

#define MAX_NS	8
#define MAX_IPS	4
#define AUTHMAP_NX	0x80000000u	/* map value: the /24 is NXDOMAIN */
#define AUTHMAP_LAME	0x40000000u	/* map value: the /24 has no working server */
#define AUTHMAP_ID	0x0fffffffu

struct nent {
	uint8_t wire[WIRE_BUF];
	int len;
	int ns[MAX_NS];		/* zones: host indices */
	int nns;
	bool resolved;		/* zones: NS known */
	uint32_t ips[MAX_IPS];	/* hosts: addresses */
	int nips;
	uint32_t set;		/* zones: server set */
};

struct nametab {
	struct nent *e;
	size_t n, cap;
	uint32_t *ht;
	size_t hmask;
};

static void nt_grow_ht(struct nametab *t)
{
	size_t cap = 64;

	while (cap < t->n * 2 + 2)
		cap <<= 1;
	free(t->ht);
	t->ht = xcalloc(cap, sizeof(*t->ht));
	t->hmask = cap - 1;
	for (size_t i = 0; i < t->n; i++) {
		size_t s = dns_wire_hash(t->e[i].wire, (size_t)t->e[i].len) & t->hmask;

		while (t->ht[s])
			s = (s + 1) & t->hmask;
		t->ht[s] = (uint32_t)i + 1;
	}
}

/* Find or add a wire name; returns its index. */
static int nt_get(struct nametab *t, const uint8_t *w, int len)
{
	size_t s;

	if (!t->ht)
		nt_grow_ht(t);
	s = dns_wire_hash(w, (size_t)len) & t->hmask;
	for (; t->ht[s]; s = (s + 1) & t->hmask) {
		struct nent *e = &t->e[t->ht[s] - 1];
		uint8_t tmp[WIRE_BUF];

		memcpy(tmp, w, (size_t)len);	/* padded copy for the SIMD compare */
		if (e->len == len && arch->eq_ci(e->wire, tmp, (size_t)len))
			return (int)t->ht[s] - 1;
	}
	if (t->n == t->cap) {
		t->cap = t->cap ? t->cap * 2 : 64;
		t->e = xrealloc(t->e, t->cap * sizeof(*t->e));
	}
	memset(&t->e[t->n], 0, sizeof(t->e[t->n]));
	memcpy(t->e[t->n].wire, w, (size_t)len);
	t->e[t->n].len = len;
	t->n++;
	if (t->n * 2 + 2 > t->hmask + 1) {
		nt_grow_ht(t);		/* rehash, includes the new entry */
	} else {
		for (s = dns_wire_hash(w, (size_t)len) & t->hmask; t->ht[s];
		     s = (s + 1) & t->hmask)
			;
		t->ht[s] = (uint32_t)t->n;
	}
	return (int)t->n - 1;
}

static void nt_free(struct nametab *t)
{
	free(t->e);
	free(t->ht);
	memset(t, 0, sizeof(*t));
}

struct discovery {
	struct sink k;
	pthread_mutex_t lock;
	int phase;
	uint32_t *z24;		/* /24 prefixes (ip >> 8) */
	int *z24zone;		/* zone index per /24, -1 unknown */
	uint8_t *nx24;		/* 1: NS query of the /24 was NXDOMAIN */
	uint8_t *fail24;	/* 1: NS query of the /24 got no answer at all */
	uint8_t *alive24;	/* 1: the PTR probe of a failed /24 was answered */
	size_t n24;
	struct nametab zones, hosts;
};

/* Collect NS targets of the answer into zone @zi. */
static void take_ns(struct discovery *d, int zi, const struct dns_msg *m)
{
	struct nent *z = &d->zones.e[zi];

	for (unsigned i = 0; i < m->nan; i++) {
		uint8_t w[WIRE_BUF];
		int wl;

		if (m->rr[i].type != DNS_T_NS)
			continue;
		wl = dns_name_expand(m->buf, m->len, m->rr[i].rd_off, w);
		if (wl <= 1)
			continue;
		int hi = nt_get(&d->hosts, w, wl);

		z = &d->zones.e[zi];	/* nt_get on hosts does not move zones */
		bool dup = false;

		for (int k = 0; k < z->nns; k++)
			dup |= z->ns[k] == hi;
		if (!dup && z->nns < MAX_NS)
			z->ns[z->nns++] = hi;
	}
	if (z->nns)
		z->resolved = true;
}

static void disc_result(struct sink *k, struct emitter *em, const struct task *t,
			const struct dns_msg *m, uint32_t srv, uint64_t rtt)
{
	struct discovery *d = container_of(k, struct discovery, k);

	pthread_mutex_lock(&d->lock);
	if (d->phase == 1) {
		bool has_ns = false;

		if (m->rcode == DNS_R_NXDOMAIN && m->nan == 0)
			d->nx24[t->tag] = 1;

		for (unsigned i = 0; i < m->nan; i++)
			has_ns |= m->rr[i].type == DNS_T_NS;
		if (has_ns) {
			int zi = nt_get(&d->zones, t->qname, t->qlen);

			take_ns(d, zi, m);
			d->z24zone[t->tag] = zi;
		} else {
			for (unsigned i = m->nan; i < m->nrr; i++) {
				uint8_t w[WIRE_BUF];
				int wl;

				if (m->rr[i].type != DNS_T_SOA)
					continue;
				wl = dns_name_expand(m->buf, m->len, m->rr[i].name_off, w);
				if (wl > 1)
					d->z24zone[t->tag] = nt_get(&d->zones, w, wl);
				break;
			}
		}
	} else if (d->phase == 2) {
		take_ns(d, (int)t->tag, m);
	} else if (d->phase == 4) {
		d->alive24[t->tag] = 1;	/* any final reply: a server works */
	} else {
		struct nent *h = &d->hosts.e[t->tag];

		for (unsigned i = 0; i < m->nan && h->nips < MAX_IPS; i++) {
			const struct dns_rr *rr = &m->rr[i];

			if (rr->type == DNS_T_A && rr->rdlen == 4) {
				const uint8_t *p = m->buf + rr->rd_off;

				h->ips[h->nips++] = ((uint32_t)p[0] << 24) |
					((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
			}
		}
	}
	pthread_mutex_unlock(&d->lock);
}

static void disc_lost(struct sink *k, struct emitter *em, const struct task *t,
		      const char *reason)
{
	struct discovery *d = container_of(k, struct discovery, k);

	if (d->phase != 1)
		return;
	pthread_mutex_lock(&d->lock);
	d->fail24[t->tag] = 1;
	pthread_mutex_unlock(&d->lock);
}

static void run_phase(struct discovery *d, const struct engine_cfg *cfg,
		      struct task *tasks, size_t n, int phase, const char *name,
		      int max_retries)
{
	struct engine_cfg ec = *cfg;
	struct engine_stats st;
	struct source *src = src_list(tasks, n);

	d->phase = phase;
	ec.phase = name;	/* progress lines as set by --stats: these take long too */
	ec.retries = MIN(ec.retries, max_retries);
	/*
	 * SERVFAIL from our recursive resolver is its final word on a lame
	 * zone: one more try, not four (in a 0.0.0.0/0 sweep ~80 % of the
	 * discovery's retries were SERVFAILs of lame /24s).
	 */
	if (ec.servfail_retries < 0 || ec.servfail_retries > 1)
		ec.servfail_retries = 1;
	engine_run(&ec, src, &d->k, &st);
	src->destroy(src);
	pr_info("authns %s: %zu queries, %llu answered, %llu lost", name, n,
		(unsigned long long)(st.answered + st.nodata + st.nxdomain),
		(unsigned long long)st.lost);
}

static void mk_task(struct task *t, const uint8_t *w, int len, uint16_t type,
		    uint32_t tag)
{
	memset(t, 0, offsetof(struct task, qname));
	memcpy(t->qname, w, (size_t)len);
	t->qlen = (uint8_t)len;
	t->qtype = type;
	t->tag = tag;
	t->nsub = 1;
	t->unit = UNIT_NONE;
}

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

	return x < y ? -1 : x > y;
}

static void map_put(struct authmap *m, uint32_t key, uint32_t val)
{
	size_t s = (key * 0x9e3779b1u) & m->mask;

	while (m->key[s] && m->key[s] != key + 1)
		s = (s + 1) & m->mask;
	m->key[s] = key + 1;
	m->val[s] = val;
}

/* murmur3 fmix32: picks the audited addresses, spread over every /24 */
static inline uint32_t mix32(uint32_t x)
{
	x ^= x >> 16;
	x *= 0x85ebca6bu;
	x ^= x >> 13;
	x *= 0xc2b2ae35u;
	x ^= x >> 16;
	return x;
}

/**
 * authmap_get() - server set of the /24 containing @ip (srvset_fn).
 * @ctx: struct authmap
 * @ip:  address, host order
 *
 * Return: set id; SRVSET_F_NXCUT alone when the /24 is NXDOMAIN and @ip
 * needs no query, or the set id | SRVSET_F_AUDIT when it is asked anyway.
 */
uint32_t authmap_get(void *ctx, uint32_t ip)
{
	const struct authmap *m = ctx;
	uint32_t key = ip >> 8, v = 0;
	size_t s = (key * 0x9e3779b1u) & m->mask;

	while (m->key[s]) {
		if (m->key[s] == key + 1) {
			v = m->val[s];
			break;
		}
		s = (s + 1) & m->mask;
	}
	if ((v & (AUTHMAP_NX | AUTHMAP_LAME)) && m->uncut &&
	    (__atomic_load_n(&m->uncut[key >> 6], __ATOMIC_RELAXED) >> (key & 63) & 1))
		return v & AUTHMAP_ID;		/* a check found the cut wrong */
	if (v & AUTHMAP_NX) {
		v &= AUTHMAP_ID;
		if (m->nx_off)
			return v;
		if (m->nx_audit && mix32(ip) % m->nx_audit == 0)
			return v | SRVSET_F_AUDIT;
		return SRVSET_F_NXCUT;
	}
	if (v & AUTHMAP_LAME) {
		v &= AUTHMAP_ID;
		if (m->lame_off)
			return v;
		/* another hash than the NX audit's: independent samples */
		if (m->lame_audit && mix32(ip ^ 0x5bd1e995u) % m->lame_audit == 0)
			return v | SRVSET_F_LAMEAUDIT;
		return SRVSET_F_LAMECUT;
	}
	return v;
}

/**
 * authmap_uncut() - stop cutting the /24 of @t (engine_cfg.audit_fail).
 * @ctx: struct authmap
 * @t:   the PTR task whose check got an answer
 *
 * Return: true if the /24 was cut until now.
 */
bool authmap_uncut(void *ctx, const struct task *t)
{
	struct authmap *m = ctx;
	uint32_t key = t->ip >> 8;
	uint64_t bit = 1ull << (key & 63);

	if (!m->uncut)
		return false;
	return !(__atomic_fetch_or(&m->uncut[key >> 6], bit, __ATOMIC_RELAXED) & bit);
}

void authmap_free(struct authmap *m)
{
	free(m->key);
	free(m->val);
	free(m->uncut);
	memset(m, 0, sizeof(*m));
}

/**
 * authns_build() - discover authoritative servers for every /24 of @set.
 * @set:       addresses to sweep (normalized)
 * @cfg:       engine settings for the discovery phases
 * @auth_port: port of the authoritative servers (53; tests use others)
 * @auth_rate: per-server ceiling, q/s
 * @map:       out: /24 -> server set
 *
 * Return: number of /24s that got authoritative servers or are NXDOMAIN
 * (both make the map worth using).
 */
int authns_build(const struct cidr_set *set, const struct engine_cfg *cfg,
		 uint16_t auth_port, double auth_rate, struct authmap *map)
{
	struct discovery d = { 0 };
	struct task *tasks;
	size_t n, cap24 = 0, sets_made = 0, set_hmask = 0;
	uint32_t **set_keys = NULL;
	uint32_t *set_lens = NULL, *set_ids = NULL, *set_ht = NULL;
	uint64_t *set_hash = NULL;
	int with_auth = 0, nx = 0, lame = 0;

	pthread_mutex_init(&d.lock, NULL);
	d.k.result = disc_result;
	d.k.lost = disc_lost;

	/* unique /24s, in address order */
	for (size_t i = 0; i < set->n; i++) {
		for (uint64_t p = set->r[i].lo >> 8; p <= set->r[i].hi >> 8; p++) {
			if (d.n24 && d.z24[d.n24 - 1] == (uint32_t)p)
				continue;
			if (d.n24 == cap24) {
				cap24 = cap24 ? cap24 * 2 : 1024;
				d.z24 = xrealloc(d.z24, cap24 * sizeof(*d.z24));
			}
			d.z24[d.n24++] = (uint32_t)p;
		}
	}
	d.z24zone = xmalloc(MAX(d.n24, 1) * sizeof(*d.z24zone));
	d.nx24 = xcalloc(MAX(d.n24, 1), sizeof(*d.nx24));
	d.fail24 = xcalloc(MAX(d.n24, 1), sizeof(*d.fail24));
	d.alive24 = xcalloc(MAX(d.n24, 1), sizeof(*d.alive24));
	for (size_t i = 0; i < d.n24; i++)
		d.z24zone[i] = -1;

	tasks = xaligned_alloc(16, MAX(d.n24, 1) * sizeof(*tasks));
	for (size_t i = 0; i < d.n24; i++) {
		uint8_t w[WIRE_BUF];
		int wl = ip4_zone24_wire(d.z24[i] << 8, w);

		mk_task(&tasks[i], w, wl, DNS_T_NS, (uint32_t)i);
	}
	run_phase(&d, cfg, tasks, d.n24, 1, "authns-24", 4);
	free(tasks);

	n = 0;
	tasks = xaligned_alloc(16, MAX(d.zones.n, 1) * sizeof(*tasks));
	for (size_t i = 0; i < d.zones.n; i++)
		if (!d.zones.e[i].resolved)
			mk_task(&tasks[n++], d.zones.e[i].wire, d.zones.e[i].len,
				DNS_T_NS, (uint32_t)i);
	if (n)
		run_phase(&d, cfg, tasks, n, 2, "authns-zone", 4);
	free(tasks);

	tasks = xaligned_alloc(16, MAX(d.hosts.n, 1) * sizeof(*tasks));
	for (size_t i = 0; i < d.hosts.n; i++)
		mk_task(&tasks[i], d.hosts.e[i].wire, d.hosts.e[i].len, DNS_T_A,
			(uint32_t)i);
	if (d.hosts.n)
		run_phase(&d, cfg, tasks, d.hosts.n, 3, "authns-host", 4);
	free(tasks);

	/* 4. one PTR probe per /24 whose NS query failed, through the resolvers */
	n = 0;
	for (size_t i = 0; i < d.n24; i++)
		n += d.fail24[i];
	if (n) {
		size_t k = 0;

		tasks = xaligned_alloc(16, n * sizeof(*tasks));
		for (size_t i = 0; i < d.n24; i++) {
			uint8_t w[WIRE_BUF];
			uint32_t ip;
			int wl;

			if (!d.fail24[i])
				continue;
			/* an address in the middle of the range, not .0 or .255 */
			ip = d.z24[i] << 8 | (1 + mix32(d.z24[i]) % 254);
			wl = ip4_ptr_wire(ip, w);
			mk_task(&tasks[k], w, wl, DNS_T_PTR, (uint32_t)i);
			tasks[k].ip = ip;
			k++;
		}
		run_phase(&d, cfg, tasks, n, 4, "authns-probe", 2);
		free(tasks);
	}

	/* one server set per distinct address list */
	for (size_t zi = 0; zi < d.zones.n; zi++) {
		struct nent *z = &d.zones.e[zi];
		uint32_t idx[MAX_NS * MAX_IPS];
		uint32_t cnt = 0;

		z->set = 0;
		for (int k = 0; k < z->nns; k++) {
			const struct nent *h = &d.hosts.e[z->ns[k]];

			for (int a = 0; a < h->nips; a++) {
				struct sockaddr_in sa = { .sin_family = AF_INET };

				sa.sin_addr.s_addr = htonl(h->ips[a]);
				sa.sin_port = htons(auth_port);
				idx[cnt++] = srv_add(&sa, SRV_AUTH, auth_rate);
			}
		}
		if (!cnt)
			continue;
		qsort(idx, cnt, sizeof(*idx), cmp_u32);
		uint32_t u = 1;

		for (uint32_t k = 1; k < cnt; k++)
			if (idx[k] != idx[u - 1])
				idx[u++] = idx[k];
		cnt = u;

		/* the same address list is one set: hash lookup, not a scan */
		uint64_t hv = fnv1a64(FNV1A64_INIT, idx, cnt * sizeof(*idx));
		size_t hs;

		if (sets_made * 2 + 2 > set_hmask + 1) {
			size_t cap = set_hmask ? (set_hmask + 1) * 2 : 1024;

			free(set_ht);
			set_ht = xcalloc(cap, sizeof(*set_ht));
			set_hmask = cap - 1;
			for (size_t k = 0; k < sets_made; k++) {
				for (hs = set_hash[k]; set_ht[hs & set_hmask]; hs++)
					;
				set_ht[hs & set_hmask] = (uint32_t)k + 1;
			}
		}
		for (hs = hv; set_ht[hs & set_hmask]; hs++) {
			uint32_t k = set_ht[hs & set_hmask] - 1;

			if (set_hash[k] == hv && set_lens[k] == cnt &&
			    !memcmp(set_keys[k], idx, cnt * sizeof(*idx))) {
				z->set = set_ids[k];
				break;
			}
		}
		if (!z->set) {
			if ((sets_made & (sets_made - 1)) == 0) {	/* 0, 1, 2, 4, ... */
				size_t cap = sets_made ? sets_made * 2 : 1;

				set_keys = xrealloc(set_keys, cap * sizeof(*set_keys));
				set_lens = xrealloc(set_lens, cap * sizeof(*set_lens));
				set_ids = xrealloc(set_ids, cap * sizeof(*set_ids));
				set_hash = xrealloc(set_hash, cap * sizeof(*set_hash));
			}
			set_keys[sets_made] = xmalloc(cnt * sizeof(*idx));
			memcpy(set_keys[sets_made], idx, cnt * sizeof(*idx));
			set_lens[sets_made] = cnt;
			set_hash[sets_made] = hv;
			z->set = set_ids[sets_made] = srvset_add(idx, cnt);
			set_ht[hs & set_hmask] = (uint32_t)sets_made + 1;
			sets_made++;
		}
	}

	size_t cap = 64;

	while (cap < d.n24 * 2 + 2)
		cap <<= 1;
	map->key = xcalloc(cap, sizeof(*map->key));
	map->val = xcalloc(cap, sizeof(*map->val));
	map->mask = cap - 1;
	for (size_t i = 0; i < d.n24; i++) {
		int zi = d.z24zone[i];
		uint32_t sid = zi >= 0 ? d.zones.e[zi].set : 0;

		if (d.nx24[i]) {
			/* the set stays: audited addresses go to the enclosing zone */
			map_put(map, d.z24[i], sid | AUTHMAP_NX);
			nx++;
		} else if (d.fail24[i] && !d.alive24[i]) {
			map_put(map, d.z24[i], sid | AUTHMAP_LAME);
			lame++;
		} else if (sid) {
			map_put(map, d.z24[i], sid);
			with_auth++;
		}
	}
	uint32_t nauth = 0;

	for (uint32_t i = 0; i < g_srv.n; i++)
		nauth += g_srv.s[i].kind == SRV_AUTH;
	pr_info("authns: %zu /24 zones, %zu zones, %zu NS hosts, %u authoritative "
		"addresses in %zu sets; %d /24 go direct, %zu via resolvers, "
		"%d /24 NXDOMAIN, %d /24 lame", d.n24, d.zones.n, d.hosts.n, nauth,
		sets_made, with_auth,
		d.n24 - (size_t)with_auth - (size_t)nx - (size_t)lame, nx, lame);

	for (size_t s = 0; s < sets_made; s++)
		free(set_keys[s]);
	free(set_keys);
	free(set_lens);
	free(set_ids);
	free(set_hash);
	free(set_ht);
	free(d.z24);
	free(d.z24zone);
	free(d.nx24);
	free(d.fail24);
	free(d.alive24);
	nt_free(&d.zones);
	nt_free(&d.hosts);
	pthread_mutex_destroy(&d.lock);
	return with_auth + nx + lame;
}
