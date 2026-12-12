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
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>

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
 * @st:        out: the numbers of the log line, or NULL
 *
 * Return: number of /24s that got authoritative servers or are NXDOMAIN
 * (both make the map worth using).
 */
int authns_build(const struct cidr_set *set, const struct engine_cfg *cfg,
		 uint16_t auth_port, double auth_rate, struct authmap *map,
		 struct authns_stats *st)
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
	if (st) {
		st->n24 = d.n24;
		st->nzones = d.zones.n;
		st->nhosts = d.hosts.n;
		st->with_auth = (uint64_t)with_auth;
		st->nx = (uint64_t)nx;
		st->lame = (uint64_t)lame;
	}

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

/* ---------------------------------------------------------------------- */
/* Cache of the discovery: FILE.authns next to the output                 */
/* ---------------------------------------------------------------------- */

/*
 * Layout, host byte order (the byte-order mark refuses a file written on
 * another kind of machine): struct cache_hdr; nsrv x u32 server address
 * (network order; the port is in the header); nsets x u32 set size;
 * nmem x u32 member (index into the addresses), the sets one after the
 * other; nmap x (u32 /24 prefix, u32 value: set number counted from 1,
 * 0 = the resolvers, | AUTHMAP_NX | AUTHMAP_LAME); u64 FNV-1a of all
 * bytes before it.
 */
#define CACHE_VERSION	1u
#define CACHE_BOM	0x01020304u
#define CACHE_MAX_SRV	(1u << 24)
#define CACHE_MAX_MAP	(1u << 24)
#define CACHE_MAX_SETN	(MAX_NS * MAX_IPS)
#define CACHE_MAX_FILE	((uint64_t)4 << 30)

static const char cache_magic[16] = "dnsfast-authns\n";

struct cache_hdr {
	char magic[16];
	uint32_t version, bom;
	uint32_t port, pad;
	uint64_t set_hash;
	uint64_t nsrv, nsets, nmem, nmap;
	uint64_t n24, nzones, nhosts, with_auth, nx, lame;
};

uint32_t authns_get32(const void *a, uint64_t i)
{
	uint32_t v;

	memcpy(&v, (const uint8_t *)a + i * 4, 4);
	return v;
}

/* Bytes of a file with these counts (all bounded first: no overflow). */
static uint64_t cache_size(uint64_t nsrv, uint64_t nsets, uint64_t nmem,
			   uint64_t nmap)
{
	return sizeof(struct cache_hdr) + 4 * (nsrv + nsets + nmem) + 8 * nmap + 8;
}

/**
 * authns_cache_encode() - file image of @c (its arrays are read as given).
 * @out: out: malloc()ed image
 * @c:   contents
 *
 * Return: image size.
 */
size_t authns_cache_encode(uint8_t **out, const struct authns_cache *c)
{
	size_t len = (size_t)cache_size(c->nsrv, c->nsets, c->nmem, c->nmap);
	uint8_t *p = xmalloc(len), *q = p;
	struct cache_hdr h;
	uint64_t sum;

	memset(&h, 0, sizeof(h));
	memcpy(h.magic, cache_magic, sizeof(h.magic));
	h.version = CACHE_VERSION;
	h.bom = CACHE_BOM;
	h.port = c->port;
	h.set_hash = c->set_hash;
	h.nsrv = c->nsrv;
	h.nsets = c->nsets;
	h.nmem = c->nmem;
	h.nmap = c->nmap;
	h.n24 = c->st.n24;
	h.nzones = c->st.nzones;
	h.nhosts = c->st.nhosts;
	h.with_auth = c->st.with_auth;
	h.nx = c->st.nx;
	h.lame = c->st.lame;
	memcpy(q, &h, sizeof(h));
	q += sizeof(h);
	memcpy(q, c->srv, 4 * c->nsrv);
	q += 4 * c->nsrv;
	memcpy(q, c->setn, 4 * c->nsets);
	q += 4 * c->nsets;
	memcpy(q, c->mem, 4 * c->nmem);
	q += 4 * c->nmem;
	memcpy(q, c->map, 8 * c->nmap);
	q += 8 * c->nmap;
	sum = fnv1a64(FNV1A64_INIT, p, (size_t)(q - p));
	memcpy(q, &sum, 8);
	*out = p;
	return len;
}

/**
 * authns_cache_parse() - check a file image and point @c into it.
 * @buf: image (untrusted)
 * @len: its size
 * @c:   out: header fields and array pointers into @buf
 *
 * Every count is bounded before it is used, the size must be exact, the
 * checksum must match, every set has 1..32 members that are valid
 * server indices, and every map value names an existing set and only
 * known flags.
 *
 * Return: 0, or -1 if anything is off.
 */
int authns_cache_parse(const uint8_t *buf, size_t len, struct authns_cache *c)
{
	struct cache_hdr h;
	uint64_t sum = 0, stored;
	const uint8_t *p;

	if (len < sizeof(h) + 8)
		return -1;
	memcpy(&h, buf, sizeof(h));
	if (memcmp(h.magic, cache_magic, sizeof(h.magic)) ||
	    h.version != CACHE_VERSION || h.bom != CACHE_BOM || h.pad ||
	    h.port == 0 || h.port > 65535)
		return -1;
	if (h.nsrv > CACHE_MAX_SRV || h.nsets > AUTHMAP_ID ||
	    h.nmem > h.nsets * CACHE_MAX_SETN || h.nmap > CACHE_MAX_MAP)
		return -1;
	if (cache_size(h.nsrv, h.nsets, h.nmem, h.nmap) != (uint64_t)len)
		return -1;
	memcpy(&stored, buf + len - 8, 8);
	if (fnv1a64(FNV1A64_INIT, buf, len - 8) != stored)
		return -1;
	p = buf + sizeof(h);
	c->srv = p;
	p += 4 * h.nsrv;
	c->setn = p;
	p += 4 * h.nsets;
	c->mem = p;
	p += 4 * h.nmem;
	c->map = p;
	for (uint64_t i = 0; i < h.nsets; i++) {
		uint32_t n = authns_get32(c->setn, i);

		if (n < 1 || n > CACHE_MAX_SETN)
			return -1;
		sum += n;
	}
	if (sum != h.nmem)
		return -1;
	for (uint64_t i = 0; i < h.nmem; i++)
		if (authns_get32(c->mem, i) >= h.nsrv)
			return -1;
	for (uint64_t i = 0; i < h.nmap; i++) {
		uint32_t key = authns_get32(c->map, 2 * i);
		uint32_t val = authns_get32(c->map, 2 * i + 1);
		uint32_t flags = val & (AUTHMAP_NX | AUTHMAP_LAME);

		if (key >= 1u << 24 || (val & ~(AUTHMAP_ID | flags)) ||
		    flags == (AUTHMAP_NX | AUTHMAP_LAME) ||
		    (val & AUTHMAP_ID) > h.nsets || (!flags && !(val & AUTHMAP_ID)))
			return -1;
	}
	c->port = (uint16_t)h.port;
	c->set_hash = h.set_hash;
	c->nsrv = h.nsrv;
	c->nsets = h.nsets;
	c->nmem = h.nmem;
	c->nmap = h.nmap;
	c->st.n24 = h.n24;
	c->st.nzones = h.nzones;
	c->st.nhosts = h.nhosts;
	c->st.with_auth = h.with_auth;
	c->st.nx = h.nx;
	c->st.lame = h.lame;
	return 0;
}

static int fsync_parent(const char *path)
{
	char *d = xstrdup(path), *sl = strrchr(d, '/');
	int fd, r = 0;

	if (sl)
		sl[sl == d] = 0;
	fd = open(sl ? d : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd >= 0) {
		r = fsync(fd);
		close(fd);
	}
	free(d);
	return r;
}

/**
 * authns_cache_save() - write the discovery that authns_build() just made.
 * @path:     cache file (written to PATH.tmp, then renamed)
 * @port:     authoritative port
 * @set_hash: fingerprint of the address set
 * @srv_base: g_srv.n before the discovery (its servers follow)
 * @set_base: g_srv.nsets before the discovery (its sets follow)
 * @m:        the map
 * @st:       numbers of the discovery
 *
 * Return: 0, or -1 (errno set, or EINVAL if the tables are not as expected).
 */
int authns_cache_save(const char *path, uint16_t port, uint64_t set_hash,
		      uint32_t srv_base, uint32_t set_base, const struct authmap *m,
		      const struct authns_stats *st)
{
	struct authns_cache c = { .port = port, .set_hash = set_hash, .st = *st };
	uint32_t *srv, *setn, *mem, *map;
	uint64_t nm = 0, k = 0;
	uint8_t *img = NULL;
	size_t len, tl = strlen(path) + 5;
	char *tmp = NULL;
	int fd, rc = -1;

	if (srv_base > g_srv.n || set_base > g_srv.nsets || !set_base) {
		errno = EINVAL;
		return -1;
	}
	c.nsrv = g_srv.n - srv_base;
	c.nsets = g_srv.nsets - set_base;
	for (uint32_t i = set_base; i < g_srv.nsets; i++)
		c.nmem += g_srv.sets[i].n;
	for (size_t i = 0; i <= m->mask; i++)
		nm += m->key[i] != 0;
	c.nmap = nm;
	srv = xmalloc(4 * MAX(c.nsrv, 1));
	setn = xmalloc(4 * MAX(c.nsets, 1));
	mem = xmalloc(4 * MAX(c.nmem, 1));
	map = xmalloc(8 * MAX(c.nmap, 1));
	for (uint64_t i = 0; i < c.nsrv; i++) {
		const struct server *sv = &g_srv.s[srv_base + i];

		if (sv->kind != SRV_AUTH || ntohs(sv->sa.sin_port) != port)
			goto bad;
		srv[i] = sv->sa.sin_addr.s_addr;
	}
	for (uint64_t i = 0; i < c.nsets; i++) {
		const struct srvset *set = &g_srv.sets[set_base + i];

		if (!set->n || set->n > CACHE_MAX_SETN)
			goto bad;
		setn[i] = set->n;
		for (uint32_t j = 0; j < set->n; j++) {
			if (set->idx[j] < srv_base || set->idx[j] >= g_srv.n)
				goto bad;
			mem[k++] = set->idx[j] - srv_base;
		}
	}
	k = 0;
	for (size_t i = 0; i <= m->mask; i++) {
		uint32_t val, id;

		if (!m->key[i])
			continue;
		val = m->val[i];
		id = val & AUTHMAP_ID;
		if (id && (id < set_base || id >= g_srv.nsets))
			goto bad;
		map[2 * k] = m->key[i] - 1;
		map[2 * k + 1] = (val & ~AUTHMAP_ID) | (id ? id - set_base + 1 : 0);
		k++;
	}
	c.srv = srv;
	c.setn = setn;
	c.mem = mem;
	c.map = map;
	len = authns_cache_encode(&img, &c);
	tmp = xmalloc(tl);
	snprintf(tmp, tl, "%s.tmp", path);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
	if (fd < 0)
		goto out;
	{
		size_t off = 0;

		while (off < len) {
			ssize_t w = write(fd, img + off, len - off);

			if (w < 0 && errno == EINTR)
				continue;
			if (w <= 0) {
				int e = w < 0 ? errno : EIO;

				close(fd);
				unlink(tmp);
				errno = e;
				goto out;
			}
			off += (size_t)w;
		}
	}
	if (fsync(fd)) {
		int e = errno;

		close(fd);
		unlink(tmp);
		errno = e;
		goto out;
	}
	close(fd);
	if (rename(tmp, path)) {
		int e = errno;

		unlink(tmp);
		errno = e;
		goto out;
	}
	fsync_parent(path);
	rc = 0;
	goto out;
bad:
	errno = EINVAL;
out:
	free(srv);
	free(setn);
	free(mem);
	free(map);
	free(img);
	free(tmp);
	return rc;
}

/**
 * authns_cache_load() - rebuild the servers, sets and map of a discovery.
 * @path:      cache file
 * @port:      authoritative port of this run (must match)
 * @set_hash:  fingerprint of this run's address set (must match)
 * @auth_rate: per-server ceiling for the servers it adds
 * @m:         out: the map
 * @st:        out: numbers of the discovery
 * @why:       out: why the file was not used
 *
 * Return: 1 loaded, 0 no such file, -1 not usable (see @why).
 */
int authns_cache_load(const char *path, uint16_t port, uint64_t set_hash,
		      double auth_rate, struct authmap *m, struct authns_stats *st,
		      const char **why)
{
	struct authns_cache c;
	struct stat sb;
	uint8_t *buf = NULL;
	uint32_t *gsrv = NULL, *gset = NULL;
	size_t cap = 64, off = 0;
	int fd, rc = -1;

	*why = NULL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT)
			return 0;
		*why = strerror(errno);
		return -1;
	}
	if (fstat(fd, &sb) || !S_ISREG(sb.st_mode) || (uint64_t)sb.st_size > CACHE_MAX_FILE) {
		*why = "not a regular file of a sane size";
		goto out;
	}
	buf = xmalloc(MAX((size_t)sb.st_size, 1));
	while (off < (size_t)sb.st_size) {
		ssize_t r = read(fd, buf + off, (size_t)sb.st_size - off);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			*why = r < 0 ? strerror(errno) : "shorter than its size";
			goto out;
		}
		off += (size_t)r;
	}
	if (authns_cache_parse(buf, off, &c)) {
		*why = "damaged or of another version";
		goto out;
	}
	if (c.port != port || c.set_hash != set_hash) {
		*why = "made for other ranges or another --auth-port";
		goto out;
	}
	gsrv = xmalloc(4 * MAX(c.nsrv, 1));
	gset = xmalloc(4 * MAX(c.nsets, 1));
	for (uint64_t i = 0; i < c.nsrv; i++) {
		struct sockaddr_in sa = { .sin_family = AF_INET };

		sa.sin_addr.s_addr = authns_get32(c.srv, i);
		sa.sin_port = htons(port);
		gsrv[i] = srv_add(&sa, SRV_AUTH, auth_rate);
	}
	{
		uint64_t k = 0;

		for (uint64_t i = 0; i < c.nsets; i++) {
			uint32_t n = authns_get32(c.setn, i), idx[CACHE_MAX_SETN];

			for (uint32_t j = 0; j < n; j++)
				idx[j] = gsrv[authns_get32(c.mem, k++)];
			gset[i] = srvset_add(idx, n);
		}
	}
	while (cap < c.nmap * 2 + 2)
		cap <<= 1;
	m->key = xcalloc(cap, sizeof(*m->key));
	m->val = xcalloc(cap, sizeof(*m->val));
	m->mask = cap - 1;
	for (uint64_t i = 0; i < c.nmap; i++) {
		uint32_t val = authns_get32(c.map, 2 * i + 1), id = val & AUTHMAP_ID;

		map_put(m, authns_get32(c.map, 2 * i),
			(val & ~AUTHMAP_ID) | (id ? gset[id - 1] : 0));
	}
	*st = c.st;
	rc = 1;
out:
	close(fd);
	free(buf);
	free(gsrv);
	free(gset);
	return rc;
}
