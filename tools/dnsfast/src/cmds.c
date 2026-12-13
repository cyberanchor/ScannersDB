// SPDX-License-Identifier: MIT
/*
 * cmds.c - resolve, brute, gen, ptr, wildcard and cidr subcommands.
 */
#include "app.h"

#include <errno.h>
#include <sys/stat.h>

/**
 * setup_resolvers() - load the recursive resolvers as server set 0.
 * @o: options
 *
 * Return: 0 or -1.
 */
int setup_resolvers(struct opts *o)
{
	uint32_t set;
	int n = srv_load_resolvers(o->resolvers, o->port, o->resolver_rate, &set);

	if (n < 0)
		return -1;
	if (set != 0) {
		pr_err("internal: resolver set is %u, expected 0", set);
		return -1;
	}
	pr_info("%d resolver%s, %s per resolver, engine %d thread%s x %d window, "
		"simd %s", n, n == 1 ? "" : "s",
		o->resolver_rate > 0 ? "rate-limited" : "unlimited", o->ec.threads,
		o->ec.threads == 1 ? "" : "s", o->ec.window, arch->name);
	return 0;
}

static uint64_t hash_common(struct opts *o, const char *cmd)
{
	uint64_t h = hash_str(FNV1A64_INIT, cmd);

	h = fnv1a64(h, o->types, (size_t)o->nt * sizeof(o->types[0]));
	h = fnv1a64(h, &o->json, sizeof(o->json));
	h = fnv1a64(h, &o->resp_only, sizeof(o->resp_only));
	h = fnv1a64(h, &o->all, sizeof(o->all));
	h = fnv1a64(h, &o->passes, sizeof(o->passes));
	/* everything else that changes what lands in the output or lost file */
	h = fnv1a64(h, &o->names_only, sizeof(o->names_only));
	h = fnv1a64(h, &o->no_lost, sizeof(o->no_lost));
	h = fnv1a64(h, &o->ec.no_rd, sizeof(o->ec.no_rd));
	h = fnv1a64(h, &o->no_wildcard, sizeof(o->no_wildcard));
	h = fnv1a64(h, &o->wild_probes, sizeof(o->wild_probes));
	h = hash_str(h, o->lost);
	for (int i = 0; i < o->nrcodes; i++)
		h = hash_str(h, o->rcodes[i]);
	return h;
}

/* ---------------------------------------------------------------------- */
/* resolve / brute / gen                                                  */
/* ---------------------------------------------------------------------- */

struct names_ctx {
	struct wild_table wt;
	bool use_wild;
};

static struct sink *names_sink(struct opts *o, void *ctx, struct writer *w)
{
	struct names_ctx *c = ctx;

	return sink_names_new(o, w, c->use_wild ? &c->wt : NULL);
}

static struct source *resolve_make(struct opts *o, void *ctx, uint32_t pass,
				   const char *prev, uint64_t skip)
{
	return src_names(pass > 1 ? prev : (o->list ? o->list : "-"), o->types,
			 o->nt, skip);
}

static int run_names(struct opts *o, struct job *j, struct names_ctx *c)
{
	int rc;

	if (c->use_wild) {
		int nw = wild_detect(&c->wt, &o->ec, o->types, o->nt, o->wild_probes);

		if (nw <= 0)
			c->use_wild = false;
	}
	rc = job_run(o, j);
	wild_free(&c->wt);
	return rc;
}

int cmd_resolve(struct opts *o)
{
	struct names_ctx c = { 0 };
	struct job j = { "resolve", resolve_make, names_sink, &c, 0 };

	if (setup_resolvers(o))
		return 1;
	if (o->wild_zones && !o->no_wildcard) {
		if (wild_load_file(&c.wt, o->wild_zones) < 0 || !c.wt.n) {
			/* asked for filtering: never run without it silently */
			if (!c.wt.n)
				pr_err("--wildcard-zones %s: no valid zone in it", o->wild_zones);
			wild_free(&c.wt);
			return 1;
		}
		c.use_wild = c.wt.n > 0;
	}
	j.hash = hash_file_identity(hash_common(o, "resolve"),
				    o->list ? o->list : "-");
	j.hash = hash_file_identity(j.hash, o->wild_zones);
	return run_names(o, &j, &c);
}

static struct source *brute_make(struct opts *o, void *ctx, uint32_t pass,
				 const char *prev, uint64_t skip)
{
	if (pass > 1)
		return src_names(prev, o->types, o->nt, skip);
	return src_brute(o->wordlist, o->domains, o->nd, o->types, o->nt, skip);
}

int cmd_brute(struct opts *o)
{
	struct names_ctx c = { 0 };
	struct job j = { "brute", brute_make, names_sink, &c, 0 };

	if (!o->wordlist || !o->nd) {
		pr_err("brute needs -w WORDLIST and -d DOMAIN[,DOMAIN...]");
		return 1;
	}
	for (int i = 0; i < o->nd; i++) {
		if (wild_add(&c.wt, o->domains[i]) < 0) {
			pr_err("invalid domain '%s'", o->domains[i]);
			wild_free(&c.wt);
			return 1;
		}
	}
	if (setup_resolvers(o)) {
		wild_free(&c.wt);
		return 1;
	}
	c.use_wild = !o->no_wildcard;
	j.hash = hash_file_identity(hash_common(o, "brute"), o->wordlist);
	for (int i = 0; i < o->nd; i++)
		j.hash = hash_str(j.hash, o->domains[i]);
	return run_names(o, &j, &c);
}

static struct source *gen_make(struct opts *o, void *ctx, uint32_t pass,
			       const char *prev, uint64_t skip)
{
	if (pass > 1)
		return src_names(prev, o->types, o->nt, skip);
	return src_pattern(o->pattern, o->start, o->end, o->types, o->nt, skip);
}

int cmd_gen(struct opts *o)
{
	struct names_ctx c = { 0 };
	struct job j = { "gen", gen_make, names_sink, &c, 0 };
	char err[128];

	if (!o->pattern || !o->end_set) {
		pr_err("gen needs -f PATTERN and -e END (and optionally -s START)");
		return 1;
	}
	if (pattern_check(o->pattern, err, sizeof(err))) {
		pr_err("pattern: %s", err);
		return 1;
	}
	if (o->end <= o->start) {
		pr_err("gen: END must be greater than START (the range is [START, END))");
		return 1;
	}
	{
		/* a pattern whose names can never be valid would "succeed" empty */
		struct task *t = xaligned_alloc(16, sizeof(*t));
		int ok = 0;
		uint64_t at[2] = { o->start, o->end - 1 };

		for (int i = 0; i < 2 && !ok; i++) {
			struct source *ps = src_pattern(o->pattern, at[i], at[i] + 1,
						       o->types, o->nt, 0);

			if (ps) {
				ok = ps->next(ps, t) == 1;
				ps->destroy(ps);
			}
		}
		free(t);
		if (!ok) {
			pr_err("pattern: '%s' gives no valid DNS name (label over 63 "
			       "or name over 255 octets, or a bad character)", o->pattern);
			return 1;
		}
	}
	if (setup_resolvers(o))
		return 1;
	if (!o->no_wildcard) {
		/* zone = the generated name without its first label */
		struct source *s = src_pattern(o->pattern, o->start, o->end, o->types,
					       o->nt, 0);
		struct task *t = xaligned_alloc(16, sizeof(*t));

		if (s && s->next(s, t) == 1) {
			size_t len = t->qlen;
			const uint8_t *p = dns_wire_parent(t->qname, &len);
			char zone[1024];

			if (*p && dns_wire_to_text(p, zone, sizeof(zone)) > 0 &&
			    wild_add(&c.wt, zone) >= 0)
				c.use_wild = true;
		}
		if (s)
			s->destroy(s);
		free(t);
	}
	j.hash = hash_str(hash_common(o, "gen"), o->pattern);
	j.hash = fnv1a64(j.hash, &o->start, sizeof(o->start));
	j.hash = fnv1a64(j.hash, &o->end, sizeof(o->end));
	return run_names(o, &j, &c);
}

/* ---------------------------------------------------------------------- */
/* ptr                                                                    */
/* ---------------------------------------------------------------------- */

struct ptr_ctx {
	struct cidr_set set;
	struct cidr_set pass_set;
	struct authmap map;
	bool auth;
};

static struct sink *ptr_sink(struct opts *o, void *ctx, struct writer *w)
{
	return sink_ptr_new(o, w);
}

static struct source *ptr_make(struct opts *o, void *ctx, uint32_t pass,
			       const char *prev, uint64_t skip)
{
	struct ptr_ctx *c = ctx;
	const struct cidr_set *set = &c->set;

	if (pass > 1) {
		uint64_t bad = 0;

		cidr_free(&c->pass_set);
		cidr_init(&c->pass_set);
		if (cidr_load(&c->pass_set, prev, &bad) < 0)
			return NULL;
		cidr_normalize(&c->pass_set);
		cidr_index_build(&c->pass_set);
		set = &c->pass_set;
	}
	return src_ptr(set, o->seed + pass, !o->no_shuffle,
		       c->auth ? authmap_get : NULL, &c->map, skip);
}

/* An argument is a range if it parses as one, otherwise a file name. */
static int load_ranges(struct cidr_set *s, char **args, int n, uint64_t *h)
{
	uint64_t bad = 0;

	for (int i = 0; i < n; i++) {
		struct range r;

		if (!cidr_parse(args[i], strlen(args[i]), &r)) {
			cidr_add(s, r.lo, r.hi);
			*h = hash_str(*h, args[i]);
			continue;
		}
		if (strcmp(args[i], "-") && access(args[i], F_OK)) {	/* "-": stdin */
			pr_err("'%s' is neither an address, a range nor an existing file", args[i]);
			return -1;
		}
		if (cidr_load(s, args[i], &bad) < 0)
			return -1;
		*h = hash_file_identity(*h, args[i]);
	}
	if (bad)
		pr_warn("%llu input lines were not addresses or ranges",
			(unsigned long long)bad);
	return 0;
}

int cmd_ptr(struct opts *o)
{
	struct ptr_ctx c = { 0 };
	struct job j = { "ptr", ptr_make, ptr_sink, &c, 0 };
	char *cache = NULL;
	struct cidr_set ex;
	uint64_t h = hash_common(o, "ptr");
	int rc;

	if (!o->ninputs) {
		pr_err("ptr needs ranges or files (CIDR, a.b.c.d, a-b), e.g. "
		       "dnsfast ptr 192.0.2.0/24 or -i prefixes.txt");
		return 1;
	}
	cidr_init(&c.set);
	cidr_init(&c.pass_set);
	cidr_init(&ex);
	rc = 1;
	if (load_ranges(&c.set, o->inputs, o->ninputs, &h) ||
	    load_ranges(&ex, o->excludes, o->nex, &h))
		goto out;
	cidr_normalize(&c.set);
	cidr_normalize(&ex);
	cidr_subtract(&c.set, &ex);
	cidr_index_build(&c.set);
	if (!c.set.total) {
		pr_err("ptr: no addresses left to query");
		goto out;
	}
	pr_info("ptr: %llu addresses in %zu ranges",
		(unsigned long long)c.set.total, c.set.n);
	if (setup_resolvers(o))
		goto out;
	c.auth = !o->no_auth;
	if (c.auth) {
		struct authns_stats st = { 0 };
		uint64_t sh = fnv1a64(FNV1A64_INIT, c.set.r, c.set.n * sizeof(*c.set.r));
		uint32_t srv_base = g_srv.n, set_base = g_srv.nsets;
		const char *why;
		int got = 0;

		/*
		 * The discovery of a 0.0.0.0/0 sweep takes ~25 min; --resume
		 * reuses it from FILE.authns (next to -o FILE) when the file
		 * is intact and made for the same ranges and --auth-port.
		 */
		struct stat os;
		bool regular = o->out && strcmp(o->out, "-") &&
			       (stat(o->out, &os) ? errno == ENOENT : S_ISREG(os.st_mode));

		if (regular && o->resume) {
			cache = xmalloc(strlen(o->out) + 8);
			sprintf(cache, "%s.authns", o->out);
			got = authns_cache_load(cache, o->auth_port, sh, o->auth_rate,
						&c.map, &st, &why);
			if (got > 0)
				pr_info("authns: loaded from %s (no discovery): %llu /24 zones, "
					"%llu zones, %llu NS hosts; %llu /24 go direct, "
					"%llu NXDOMAIN, %llu lame", cache,
					(unsigned long long)st.n24,
					(unsigned long long)st.nzones,
					(unsigned long long)st.nhosts,
					(unsigned long long)st.with_auth,
					(unsigned long long)st.nx,
					(unsigned long long)st.lame);
			else if (got < 0)
				pr_warn("%s not used (%s): discovering again", cache, why);
		} else if (regular) {
			cache = xmalloc(strlen(o->out) + 8);
			sprintf(cache, "%s.authns", o->out);
		}
		if (got <= 0) {
			got = authns_build(&c.set, &o->ec, o->auth_port, o->auth_rate,
					   &c.map, &st);
			if (got > 0 && cache &&
			    authns_cache_save(cache, o->auth_port, sh, srv_base,
					      set_base, &c.map, &st))
				pr_warn("%s: %s: a resumed run will discover again",
					cache, strerror(errno));
		}
		if (got <= 0) {
			pr_info("ptr: no authoritative servers found, using the resolvers");
			c.auth = false;
		}
	}
	c.map.nx_off = o->no_nx_cut;
	c.map.nx_audit = o->nx_audit;
	c.map.lame_off = o->no_lame_cut;
	c.map.lame_audit = o->lame_audit;
	if (c.auth && ((!o->no_nx_cut && o->nx_audit) ||
		       (!o->no_lame_cut && o->lame_audit))) {
		/* a check that finds a cut wrong lifts it for the rest of the job */
		c.map.uncut = xcalloc((1u << 24) / 64, sizeof(*c.map.uncut));
		o->ec.audit_fail = authmap_uncut;
		o->ec.audit_ctx = &c.map;
	}
	h = fnv1a64(h, &o->no_shuffle, sizeof(o->no_shuffle));
	h = hash_str(h, o->match);
	j.hash = h;
	rc = job_run(o, &j);
	if (cache && (rc == 0 || rc == 2))
		unlink(cache);		/* the job is done: like the checkpoint */
out:
	free(cache);
	authmap_free(&c.map);
	cidr_free(&ex);
	cidr_free(&c.set);
	cidr_free(&c.pass_set);
	return rc;
}

/* ---------------------------------------------------------------------- */
/* wildcard                                                               */
/* ---------------------------------------------------------------------- */

int cmd_wildcard(struct opts *o)
{
	struct wild_table wt = { 0 };
	FILE *f = stdout;

	for (int i = 0; i < o->ninputs; i++)
		if (wild_add(&wt, o->inputs[i]) < 0)
			pr_warn("invalid zone '%s'", o->inputs[i]);
	if (o->list && wild_load_file(&wt, o->list) < 0) {
		wild_free(&wt);
		return 1;
	}
	if (!wt.n) {
		pr_err("wildcard needs zones (arguments or -l FILE)");
		wild_free(&wt);
		return 1;
	}
	if (setup_resolvers(o)) {
		wild_free(&wt);
		return 1;
	}
	wild_detect(&wt, &o->ec, o->types, o->nt, o->wild_probes);
	if (o->out && strcmp(o->out, "-") && !(f = fopen(o->out, "w"))) {
		pr_err("%s: %s", o->out, strerror(errno));
		wild_free(&wt);
		return 1;
	}
	int rc = 0;

	for (size_t i = 0; i < wt.n; i++) {
		const struct wild_zone *z = &wt.z[i];
		const char *state = z->wildcard ? "wildcard" :
				    (z->nx ? "no" : "unknown");

		if (o->json) {
			char buf[600], *p = buf;

			p = format_json_str(p, buf + sizeof(buf), z->text, strlen(z->text));
			fprintf(f, "{\"zone\":%.*s,\"state\":\"%s\",\"answered\":%d,"
				"\"nxdomain\":%d,\"lost\":%d,\"values\":%d}\n",
				p ? (int)(p - buf) : 2, p ? buf : "\"\"", state,
				z->answered, z->nx, z->lost, z->nkeys);
		} else {
			fprintf(f, "%s\t%s\n", z->text, state);
		}
	}
	if (f != stdout ? fclose(f) != 0 : fflush(stdout) != 0) {
		pr_err("%s: %s", f != stdout ? o->out : "stdout", strerror(errno));
		rc = 1;
	}
	wild_free(&wt);
	return rc;
}

/* ---------------------------------------------------------------------- */
/* cidr (mapcidr-style)                                                   */
/* ---------------------------------------------------------------------- */

static void print_prefix(uint32_t base, int plen, void *ctx)
{
	char ip[16];

	ip4_text(base, ip);
	fprintf(ctx, "%s/%d\n", ip, plen);
}

int cmd_cidr(struct opts *o)
{
	struct cidr_set s, ex;
	uint64_t h = 0;
	FILE *f = stdout;
	static char dash[] = "-";
	char *def[] = { dash };
	int rc = 0;

	cidr_init(&s);
	cidr_init(&ex);
	if (load_ranges(&s, o->ninputs ? o->inputs : def, o->ninputs ? o->ninputs : 1,
			&h) ||
	    load_ranges(&ex, o->excludes, o->nex, &h)) {
		cidr_free(&s);
		cidr_free(&ex);
		return 1;
	}
	cidr_normalize(&s);
	cidr_normalize(&ex);
	cidr_subtract(&s, &ex);
	cidr_index_build(&s);
	if (o->out && strcmp(o->out, "-") && !(f = fopen(o->out, "w"))) {
		pr_err("%s: %s", o->out, strerror(errno));
		cidr_free(&s);
		cidr_free(&ex);
		return 1;
	}
	switch (o->cidr_op) {
	case CIDR_COUNT:
		fprintf(f, "%llu\n", (unsigned long long)s.total);
		break;
	case CIDR_EXPAND:
	case CIDR_SHUFFLE: {
		struct perm p;
		char ip[16];

		if (!o->seed_set) {
			struct rng r;

			rng_seed_random(&r);
			o->seed = rng_next(&r);
		}
		perm_init(&p, s.total, o->seed, o->cidr_op == CIDR_SHUFFLE);
		for (uint64_t i = 0; i < s.total; i++) {
			ip4_text(cidr_at(&s, perm_at(&p, i)), ip);
			fputs(ip, f);
			fputc('\n', f);
		}
		break;
	}
	case CIDR_SPLIT:
		for (size_t i = 0; i < s.n; i++) {
			uint64_t lo = s.r[i].lo, hi = s.r[i].hi;
			uint64_t step = 1ULL << (32 - o->split);

			for (uint64_t b = lo & ~(step - 1); b <= hi; b += step) {
				uint64_t a = MAX(b, lo), e = MIN(b + step - 1, hi);

				cidr_aggregate_range((uint32_t)a, (uint32_t)e,
						     print_prefix, f);
			}
		}
		break;
	default:
		for (size_t i = 0; i < s.n; i++)
			cidr_aggregate_range(s.r[i].lo, s.r[i].hi, print_prefix, f);
		break;
	}
	if (f != stdout) {
		if (fclose(f)) {
			pr_err("%s: %s", o->out, strerror(errno));
			rc = 1;
		}
	} else if (fflush(stdout) && errno != EPIPE) {
		pr_err("stdout: %s", strerror(errno));
		rc = 1;
	}
	cidr_free(&s);
	cidr_free(&ex);
	return rc;
}
