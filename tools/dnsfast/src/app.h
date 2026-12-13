/* SPDX-License-Identifier: MIT */
/*
 * app.h - command line options and the pieces the subcommands share.
 */
#ifndef DNSFAST_APP_H
#define DNSFAST_APP_H

#include "engine.h"
#include "source.h"
#include "cidr.h"

#include <regex.h>

/**
 * struct opts - everything the command line can set.
 */
struct opts {
	const char *cmd;
	struct engine_cfg ec;

	/* servers */
	const char *resolvers;
	double resolver_rate, auth_rate;
	uint16_t port, auth_port;

	/* output and job control */
	const char *out, *lost;
	bool json, resp_only, all, force, resume, no_lost, names_only;
	char *rcodes[9];		/* --rcode filter, each status at most once */
	int nrcodes;
	int passes;
	double pass_factor;
	uint32_t ckpt_window;		/* --ckpt-window: units ahead of the checkpoint */
	uint64_t seed;
	bool seed_set;
	const char *simd;

	/* inputs */
	const char *list;
	uint16_t types[MAX_TYPES];
	int nt;
	char **domains;
	int nd;
	const char *wordlist;
	const char *pattern;
	uint64_t start, end;
	bool end_set;
	char **inputs;
	int ninputs;
	char **excludes;
	int nex;
	bool no_auth, no_shuffle;
	bool no_nx_cut, no_lame_cut;
	uint32_t nx_audit, lame_audit;
	const char *match;
	regex_t re;
	bool have_re;
	bool no_wildcard;
	int wild_probes;
	const char *wild_zones;

	/* asn */
	const char *sources, *merge;
	bool aggregate;
	int net_timeout;

	/* cidr */
	int cidr_op;
	int split;

	/* resolvers */
	const char *nx_zone, *baseline, *checks, *report;

	/* --events: per-task log of a sample */
	const char *events;
	uint32_t events_sample;

	/* tracing (builds with -DDNSFAST_TRACE) */
	const char *trace_path;
	bool profile;
	uint64_t trace_events;
};

enum { CIDR_AGGREGATE, CIDR_COUNT, CIDR_EXPAND, CIDR_SPLIT, CIDR_SHUFFLE };

/* sinks.c */
struct wild_table;
struct sink *sink_names_new(struct opts *o, struct writer *w,
			    struct wild_table *wt);
struct sink *sink_ptr_new(struct opts *o, struct writer *w);
void sink_free(struct sink *k);
uint64_t sink_wild_dropped(struct sink *k);

/* wildcard.c */
struct wild_zone {
	uint8_t wire[WIRE_BUF];
	int wlen;
	char text[256];
	bool wildcard;
	int answered, nx, lost;
	int nkeys;
	uint32_t keys[64];
};

struct wild_table {
	struct wild_zone *z;
	size_t n;
	uint32_t *ht;
	size_t hmask;
};

int wild_add(struct wild_table *t, const char *zone);
int wild_load_file(struct wild_table *t, const char *path);
int wild_detect(struct wild_table *t, const struct engine_cfg *cfg,
		const uint16_t *types, int nt, int probes);
const struct wild_zone *wild_find(const struct wild_table *t,
				  const uint8_t *qname, size_t qlen);
bool wild_hit(const struct wild_zone *z, const struct dns_msg *m);
void wild_free(struct wild_table *t);

/* authns.c */
struct authmap {
	uint32_t *key;
	uint32_t *val;
	size_t mask;
	bool nx_off;		/* --no-nx-cut: NXDOMAIN /24s are asked like others */
	uint32_t nx_audit;	/* ask 1 in N addresses of NXDOMAIN /24s, 0 = none */
	bool lame_off;		/* --no-lame-cut: lame /24s are asked like others */
	uint32_t lame_audit;	/* ask 1 in N addresses of lame /24s, 0 = none */
	uint64_t *uncut;	/* 2^24 bits: /24s whose cut a failed check lifted */
};

/* numbers of a discovery, for its log line (also kept in the cache) */
struct authns_stats {
	uint64_t n24, nzones, nhosts, with_auth, nx, lame;
};

int authns_build(const struct cidr_set *set, const struct engine_cfg *cfg,
		 uint16_t auth_port, double auth_rate, struct authmap *map,
		 struct authns_stats *st);

/*
 * Cache of a discovery (FILE.authns next to -o FILE), so --resume skips
 * the NS discovery. authns_cache_parse() checks a file image completely
 * (it sees untrusted bytes: tests/fuzz.c); the arrays then point into the
 * buffer and are read with authns_get32().
 */
struct authns_cache {
	uint16_t port;
	uint64_t set_hash;
	struct authns_stats st;
	uint64_t nsrv, nsets, nmem, nmap;
	const void *srv;	/* nsrv x address, network byte order */
	const void *setn;	/* nsets x set size */
	const void *mem;	/* nmem x index into srv, the sets one after the other */
	const void *map;	/* nmap x (/24, set number from 1 | NX | LAME flags) */
};

uint32_t authns_get32(const void *a, uint64_t i);
size_t authns_cache_encode(uint8_t **out, const struct authns_cache *c);
int authns_cache_parse(const uint8_t *buf, size_t len, struct authns_cache *c);
int authns_cache_save(const char *path, uint16_t port, uint64_t set_hash,
		      uint32_t srv_base, uint32_t set_base, const struct authmap *m,
		      const struct authns_stats *st);
int authns_cache_load(const char *path, uint16_t port, uint64_t set_hash,
		      double auth_rate, struct authmap *m, struct authns_stats *st,
		      const char **why);
uint32_t authmap_get(void *ctx, uint32_t ip);
bool authmap_uncut(void *ctx, const struct task *t);
void authmap_free(struct authmap *m);

/* commands */
int cmd_resolve(struct opts *o);
int cmd_brute(struct opts *o);
int cmd_gen(struct opts *o);
int cmd_ptr(struct opts *o);
int cmd_wildcard(struct opts *o);
int cmd_resolvers(struct opts *o);
int cmd_cidr(struct opts *o);
int cmd_asn(struct opts *o);
struct cidr_set;
long asn_parse_test(int kind, char *buf, size_t n, struct cidr_set *s);
int cmd_bench(struct opts *o);
int cmd_cpu(struct opts *o);

/* jobs.c: multi-pass runner with checkpoint/resume */
struct job {
	const char *name;
	struct source *(*make)(struct opts *o, void *ctx, uint32_t pass,
			       const char *prev_lost, uint64_t skip);
	struct sink *(*sink)(struct opts *o, void *ctx, struct writer *w);
	void *ctx;
	uint64_t hash;
};

int job_run(struct opts *o, struct job *j);
uint64_t hash_file_identity(uint64_t h, const char *path);
uint64_t hash_str(uint64_t h, const char *s);

/* misc */
int setup_resolvers(struct opts *o);

#endif /* DNSFAST_APP_H */
