// SPDX-License-Identifier: MIT
/*
 * wildcard.c - wildcard zone detection and filtering.
 *
 * A zone is treated as a wildcard when a random label under it resolves.
 * Several probes per zone (and per queried type) collect the set of
 * answer values the wildcard returns; afterwards an answer is dropped when
 * every record in it is in that set (the puredns approach). Real names that
 * happen to point at exactly the wildcard's addresses are dropped too; that
 * is the price of the method and is reported in the summary.
 */
#include "app.h"

#include <pthread.h>

static size_t ht_slot(const struct wild_table *t, uint32_t h)
{
	return h & t->hmask;
}

static void ht_rebuild(struct wild_table *t)
{
	size_t cap = 16;

	while (cap < t->n * 2)
		cap <<= 1;
	free(t->ht);
	t->ht = xcalloc(cap, sizeof(*t->ht));
	t->hmask = cap - 1;
	for (size_t i = 0; i < t->n; i++) {
		size_t s = ht_slot(t, dns_wire_hash(t->z[i].wire, (size_t)t->z[i].wlen));

		while (t->ht[s])
			s = (s + 1) & t->hmask;
		t->ht[s] = (uint32_t)i + 1;
	}
}

/**
 * wild_add() - add a zone (text) to the table.
 * @t:    table
 * @zone: zone name
 *
 * Return: zone index, or -1 if the name is invalid.
 */
int wild_add(struct wild_table *t, const char *zone)
{
	struct wild_zone *z;

	t->z = xrealloc(t->z, (t->n + 1) * sizeof(*t->z));
	z = &t->z[t->n];
	memset(z, 0, sizeof(*z));
	z->wlen = name_to_wire(zone, strlen(zone), z->wire);
	if (z->wlen <= 1)
		return -1;
	dns_wire_to_text(z->wire, z->text, sizeof(z->text));
	t->n++;
	ht_rebuild(t);
	return (int)t->n - 1;
}

int wild_load_file(struct wild_table *t, const char *path)
{
	struct lreader lr;
	const char *line;
	size_t len;
	int r, n = 0;

	if (lr_open(&lr, path))
		return -1;
	while ((r = lr_next(&lr, &line, &len)) > 0) {
		char buf[300];
		size_t tl;
		const char *tok = tok_first(line, len, &tl);

		if (!tl || *tok == '#' || tl >= sizeof(buf))
			continue;
		memcpy(buf, tok, tl);
		buf[tl] = 0;
		if (wild_add(t, buf) < 0)
			pr_warn("%s: invalid zone '%s'", path, buf);
		else
			n++;
	}
	lr_close(&lr);
	return r < 0 ? -1 : n;
}

/**
 * wild_find() - the most specific listed zone that is a proper parent of
 *               @qname.
 * @t:     table
 * @qname: wire name (inside a WIRE_BUF buffer)
 * @qlen:  its length
 *
 * Return: zone or NULL.
 */
const struct wild_zone *wild_find(const struct wild_table *t,
				  const uint8_t *qname, size_t qlen)
{
	const uint8_t *p = qname;
	size_t len = qlen;

	if (!t || !t->n)
		return NULL;
	while (*p) {
		p = dns_wire_parent(p, &len);
		if (!*p)
			break;
		for (size_t s = ht_slot(t, dns_wire_hash(p, len)); t->ht[s];
		     s = (s + 1) & t->hmask) {
			const struct wild_zone *z = &t->z[t->ht[s] - 1];

			if ((size_t)z->wlen == len && arch->eq_ci(z->wire, p, len))
				return z;
		}
	}
	return NULL;
}

static bool has_key(const struct wild_zone *z, uint32_t k)
{
	for (int i = 0; i < z->nkeys; i++)
		if (z->keys[i] == k)
			return true;
	return false;
}

/**
 * wild_hit() - is this answer indistinguishable from the zone's wildcard?
 * @z: wildcard zone
 * @m: reply with at least one answer
 */
bool wild_hit(const struct wild_zone *z, const struct dns_msg *m)
{
	if (!m->nan)
		return false;
	for (unsigned i = 0; i < m->nan; i++)
		if (!has_key(z, dns_rdata_key(m, &m->rr[i])))
			return false;
	return true;
}

struct wcol {
	struct sink k;
	struct wild_table *t;
	pthread_mutex_t lock;
};

static void wcol_result(struct sink *k, struct emitter *em, const struct task *t,
			const struct dns_msg *m, uint32_t srv, uint64_t rtt)
{
	struct wcol *c = container_of(k, struct wcol, k);
	struct wild_zone *z = &c->t->z[t->tag];

	pthread_mutex_lock(&c->lock);
	if (m->rcode == DNS_R_NOERROR && m->nan) {
		z->answered++;
		for (unsigned i = 0; i < m->nan; i++) {
			uint32_t key = dns_rdata_key(m, &m->rr[i]);

			if (!has_key(z, key) && z->nkeys < (int)ARRAY_SIZE(z->keys))
				z->keys[z->nkeys++] = key;
		}
	} else {
		z->nx++;
	}
	pthread_mutex_unlock(&c->lock);
}

static void wcol_lost(struct sink *k, struct emitter *em, const struct task *t,
		      const char *reason)
{
	struct wcol *c = container_of(k, struct wcol, k);

	pthread_mutex_lock(&c->lock);
	c->t->z[t->tag].lost++;
	pthread_mutex_unlock(&c->lock);
}

/**
 * wild_detect() - probe every zone of @t with random labels.
 * @t:      zones
 * @cfg:    engine settings (recursive set 0)
 * @types:  types the real run asks for (A is always probed too)
 * @nt:     number of types
 * @probes: random names per zone and type
 *
 * Return: number of wildcard zones, or -1.
 */
int wild_detect(struct wild_table *t, const struct engine_cfg *cfg,
		const uint16_t *types, int nt, int probes)
{
	uint16_t pt[MAX_TYPES + 1];
	int npt = 0, nwild = 0;
	size_t ntask, k = 0;
	struct task *tasks;
	struct engine_cfg ec = *cfg;
	struct engine_stats st;
	struct wcol col = { 0 };
	struct source *src;
	struct rng r;

	if (!t->n)
		return 0;
	pt[npt++] = DNS_T_A;
	for (int i = 0; i < nt; i++)
		if (types[i] != DNS_T_A && npt < MAX_TYPES + 1)
			pt[npt++] = types[i];
	ntask = t->n * (size_t)probes * (size_t)npt;
	tasks = xaligned_alloc(16, ntask * sizeof(*tasks));
	rng_seed_random(&r);
	for (size_t zi = 0; zi < t->n; zi++) {
		for (int p = 0; p < probes; p++) {
			for (int ty = 0; ty < npt; ty++) {
				struct task *tk = &tasks[k++];
				char name[300];
				uint64_t a = arch->hex8((uint32_t)rng_next(&r), false);
				uint64_t b = arch->hex8((uint32_t)rng_next(&r), false);
				int n, wl;

				memcpy(name, &a, 8);
				memcpy(name + 8, &b, 8);
				n = 16 + snprintf(name + 16, sizeof(name) - 16, ".%s",
						  t->z[zi].text);
				memset(tk, 0, offsetof(struct task, qname));
				wl = name_to_wire(name, (size_t)n, tk->qname);
				if (wl < 0 || dns_wire_special(tk->qname, (size_t)wl)) {
					/* zone too long for a probe label, or a
					 * name never sent (RFC 7686, RFC 6761) */
					k--;
					continue;
				}
				tk->unit = UNIT_NONE;
				tk->tag = (uint32_t)zi;
				tk->qtype = pt[ty];
				tk->nsub = 1;
				tk->qlen = (uint8_t)wl;
			}
		}
	}
	pthread_mutex_init(&col.lock, NULL);
	col.t = t;
	col.k.result = wcol_result;
	col.k.lost = wcol_lost;
	ec.phase = "wildcard";
	ec.stats_sec = 0;
	src = src_list(tasks, k);
	engine_run(&ec, src, &col.k, &st);
	src->destroy(src);
	free(tasks);
	pthread_mutex_destroy(&col.lock);
	for (size_t zi = 0; zi < t->n; zi++) {
		struct wild_zone *z = &t->z[zi];

		z->wildcard = z->answered > 0;
		if (z->wildcard) {
			nwild++;
			pr_info("wildcard: %s answers random names (%d/%d probes, %d "
				"distinct values); matching answers are filtered",
				z->text, z->answered, probes * npt, z->nkeys);
		} else if (z->lost && !z->nx) {
			pr_warn("wildcard: no probe of %s was answered; the zone is "
				"NOT checked", z->text);
		}
	}
	return nwild;
}

void wild_free(struct wild_table *t)
{
	free(t->z);
	free(t->ht);
	memset(t, 0, sizeof(*t));
}
