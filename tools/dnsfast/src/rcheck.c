// SPDX-License-Identifier: MIT
/*
 * rcheck.c - "resolvers": keep only resolvers that tell the truth.
 *
 * Every candidate gets its own server set, so each check goes to exactly
 * that resolver (retries included). A candidate passes when:
 *
 *   - random names under --nx-zone (default "invalid,iana.org": the RFC
 *     6761 special-use TLD, whose NXDOMAIN comes from the root, and one
 *     ordinary registered zone) come back NXDOMAIN: resolvers that
 *     "helpfully" answer them (NXDOMAIN hijacking, ad injection) would
 *     make every sweep a wildcard. example.com is no good any more: since
 *     2026 it answers NOERROR/NODATA for any name;
 *   - each --check name (default one.one.one.one, dns.google) resolves,
 *     and shares at least one address with what the --baseline resolvers
 *     return (CDNs may rotate, so equality is too strict);
 *   - nothing timed out after the retries.
 */
#include "app.h"

#include <errno.h>
#include <math.h>
#include <pthread.h>

#define NX_PROBES	2
#define MAX_CHECKS	8
#define MAX_KEYS	16

struct rtest {
	int done;		/* 0 = lost, 1 = answered */
	int rcode;
	bool data;
	int nkeys;
	uint32_t keys[MAX_KEYS];
	double rtt_ms;
	char why[16];
};

struct rentity {
	uint32_t srv;
	uint32_t set;
	struct rtest t[NX_PROBES + MAX_CHECKS];
};

struct rcol {
	struct sink k;
	pthread_mutex_t lock;
	struct rentity *e;
};

static void rc_result(struct sink *k, struct emitter *em, const struct task *t,
		      const struct dns_msg *m, uint32_t srv, uint64_t rtt)
{
	struct rcol *c = container_of(k, struct rcol, k);
	struct rtest *x = &c->e[t->tag >> 8].t[t->tag & 0xff];

	pthread_mutex_lock(&c->lock);
	x->done = 1;
	x->rcode = m->rcode;
	x->rtt_ms = (double)rtt / 1e6;
	for (unsigned i = 0; i < m->nan; i++) {
		if (!dns_type_answers(m->rr[i].type, t->qtype))
			continue;
		x->data = true;
		if (x->nkeys < MAX_KEYS)
			x->keys[x->nkeys++] = dns_rdata_key(m, &m->rr[i]);
	}
	/* an NXDOMAIN probe answered with data of another type is hijacked too */
	if (m->rcode == DNS_R_NOERROR && m->nan)
		x->data = true;
	pthread_mutex_unlock(&c->lock);
}

static void rc_lost(struct sink *k, struct emitter *em, const struct task *t,
		    const char *reason)
{
	struct rcol *c = container_of(k, struct rcol, k);
	struct rtest *x = &c->e[t->tag >> 8].t[t->tag & 0xff];

	pthread_mutex_lock(&c->lock);
	x->done = 0;
	snprintf(x->why, sizeof(x->why), "%s", reason);
	pthread_mutex_unlock(&c->lock);
}

static int split_list(const char *s, char **out, int max)
{
	char *copy = xstrdup(s), *save = NULL;
	int n = 0;

	for (char *t = strtok_r(copy, ",", &save); t && n < max;
	     t = strtok_r(NULL, ",", &save))
		if (*t)
			out[n++] = xstrdup(t);
	free(copy);
	return n;
}

static bool intersects(const struct rtest *a, const uint32_t *keys, int n)
{
	for (int i = 0; i < a->nkeys; i++)
		for (int j = 0; j < n; j++)
			if (a->keys[i] == keys[j])
				return true;
	return false;
}

int cmd_resolvers(struct opts *o)
{
	const char *spec = o->list ? o->list : (o->ninputs ? o->inputs[0] : NULL);
	char *checks[MAX_CHECKS], *nxz[NX_PROBES];
	int nchk, nnx, ncand, nbase, good = 0;
	uint32_t cand_set, base_set;
	struct rentity *ents;
	struct task *tasks;
	size_t nt = 0, ne;
	struct rcol col = { 0 };
	struct engine_cfg ec = o->ec;
	struct engine_stats st;
	struct source *src;
	FILE *out = stdout, *rep = NULL;
	struct rng r;

	if (!spec) {
		pr_err("resolvers needs a list: -l FILE, or a comma separated list");
		return 1;
	}
	ncand = srv_load_resolvers(spec, o->port, o->resolver_rate, &cand_set);
	if (ncand < 0)
		return 1;
	nbase = srv_load_resolvers(o->baseline, 53, o->resolver_rate, &base_set);
	if (nbase < 0)
		return 1;
	nchk = split_list(o->checks, checks, MAX_CHECKS);
	nnx = split_list(o->nx_zone, nxz, NX_PROBES);
	if (!nnx) {
		pr_err("--nx-zone: empty list");
		return 1;
	}
	ne = (size_t)ncand + (size_t)nbase;
	ents = xcalloc(ne, sizeof(*ents));
	for (int i = 0; i < ncand; i++)
		ents[i].srv = g_srv.sets[cand_set].idx[i];
	for (int i = 0; i < nbase; i++)
		ents[ncand + i].srv = g_srv.sets[base_set].idx[i];
	for (size_t i = 0; i < ne; i++)
		ents[i].set = srvset_add(&ents[i].srv, 1);

	tasks = xaligned_alloc(16, ne * (NX_PROBES + MAX_CHECKS) * sizeof(*tasks));
	rng_seed_random(&r);
	for (size_t i = 0; i < ne; i++) {
		int first = i < (size_t)ncand ? 0 : NX_PROBES;

		for (int k = first; k < NX_PROBES + nchk; k++) {
			struct task *t = &tasks[nt];
			char name[400];
			int n, wl;

			if (k < NX_PROBES) {
				uint64_t a = arch->hex8((uint32_t)rng_next(&r), false);
				uint64_t b = arch->hex8((uint32_t)rng_next(&r), false);

				memcpy(name, &a, 8);
				memcpy(name + 8, &b, 8);
				n = 16 + snprintf(name + 16, sizeof(name) - 16, ".%s",
						  nxz[k % nnx]);
			} else {
				n = snprintf(name, sizeof(name), "%s", checks[k - NX_PROBES]);
			}
			memset(t, 0, offsetof(struct task, qname));
			wl = name_to_wire(name, (size_t)n, t->qname);
			if (wl < 0 || dns_wire_special(t->qname, (size_t)wl)) {
				/* RFC 7686 / RFC 6761 6.3 names are never sent */
				pr_err("%s check name '%s'", wl < 0 ? "invalid" : "special-use",
				       name);
				for (int c = 0; c < nchk; c++)
					free(checks[c]);
				for (int c = 0; c < nnx; c++)
					free(nxz[c]);
				free(tasks);
				free(ents);
				return 1;
			}
			t->qlen = (uint8_t)wl;
			t->qtype = DNS_T_A;
			t->nsub = 1;
			t->unit = UNIT_NONE;
			t->srvset = ents[i].set;
			t->tag = (uint32_t)(i << 8) | (uint32_t)k;
			nt++;
		}
	}
	pthread_mutex_init(&col.lock, NULL);
	col.e = ents;
	col.k.result = rc_result;
	col.k.lost = rc_lost;
	ec.phase = "resolvers";
	ec.retries = MIN(ec.retries, 2);
	src = src_list(tasks, nt);
	if (engine_run(&ec, src, &col.k, &st) == 130)
		pr_warn("interrupted; results are incomplete");
	src->destroy(src);

	if (o->out && strcmp(o->out, "-") && !(out = fopen(o->out, "w"))) {
		pr_err("%s: %s", o->out, strerror(errno));
		return 1;
	}
	if (o->report && !(rep = fopen(o->report, "w"))) {
		pr_err("%s: %s", o->report, strerror(errno));
		if (out != stdout)
			fclose(out);
		return 1;
	}
	for (int i = 0; i < ncand; i++) {
		const struct rentity *e = &ents[i];
		const char *why = NULL;
		double rtt = 0;
		int nrtt = 0;

		for (int k = 0; k < NX_PROBES + nchk && !why; k++) {
			const struct rtest *x = &e->t[k];

			if (!x->done) {
				why = x->why[0] ? x->why : "timeout";
				break;
			}
			rtt += x->rtt_ms;
			nrtt++;
			if (k < NX_PROBES) {
				if (x->rcode != DNS_R_NXDOMAIN)
					why = x->data ? "nxdomain-hijack" : "no-nxdomain";
				continue;
			}
			if (x->rcode != DNS_R_NOERROR || !x->data) {
				why = "no-answer";
				continue;
			}
			uint32_t bk[MAX_KEYS * 8];
			int nb = 0;

			for (int b = 0; b < nbase; b++) {
				const struct rtest *y = &ents[ncand + b].t[k];

				for (int q = 0; y->done && q < y->nkeys &&
				     nb < (int)ARRAY_SIZE(bk); q++)
					bk[nb++] = y->keys[q];
			}
			if (nb && !intersects(x, bk, nb))
				why = "wrong-answer";
		}
		if (!why) {
			const struct server *sv = &g_srv.s[e->srv];

			good++;
			if (ntohs(sv->sa.sin_port) == 53)
				fprintf(out, "%.*s\n", (int)strcspn(sv->label, ":"),
					sv->label);
			else
				fprintf(out, "%s\n", sv->label);
		}
		if (rep)
			fprintf(rep, "%s\t%s\t%.1fms\n", g_srv.s[e->srv].label,
				why ? why : "ok", nrtt ? rtt / nrtt : 0.0);
		else if (why)
			pr_info("resolver %s rejected: %s", g_srv.s[e->srv].label, why);
	}
	pr_info("resolvers: %d of %d passed", good, ncand);
	bool io_err = false;

	if (out != stdout ? fclose(out) != 0 : fflush(stdout) != 0)
		io_err = true;
	if (rep && fclose(rep))
		io_err = true;
	if (io_err)
		pr_err("writing the resolver list or report failed: %s", strerror(errno));
	for (int i = 0; i < nchk; i++)
		free(checks[i]);
	for (int i = 0; i < nnx; i++)
		free(nxz[i]);
	free(tasks);
	free(ents);
	pthread_mutex_destroy(&col.lock);
	return io_err ? 1 : good ? 0 : 2;
}
