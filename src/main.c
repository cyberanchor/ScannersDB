// SPDX-License-Identifier: MIT
/*
 * main.c - command line front end of dnsfast.
 *
 * Exit status: 0 all answered, 2 some tasks unanswered (see the .lost file)
 * or nothing passed, 1 usage or runtime error, 130 interrupted (resume
 * with --resume).
 */
#include "app.h"

#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

enum cmd_id {
	C_RESOLVE = 1 << 0, C_BRUTE = 1 << 1, C_GEN = 1 << 2, C_PTR = 1 << 3,
	C_WILDCARD = 1 << 4, C_RESOLVERS = 1 << 5, C_CIDR = 1 << 6,
	C_ASN = 1 << 7, C_BENCH = 1 << 8, C_CPU = 1 << 9,
};

#define C_NAMES	(C_RESOLVE | C_BRUTE | C_GEN)
#define C_JOB	(C_NAMES | C_PTR)
#define C_DNS	(C_JOB | C_WILDCARD | C_RESOLVERS)
#define C_OUT	(C_DNS | C_CIDR | C_ASN)
#define C_ALL	0x3ff

static const struct {
	const char *name;
	unsigned id;
	int (*fn)(struct opts *);
	const char *summary;
} commands[] = {
	{ "resolve", C_RESOLVE, cmd_resolve, "resolve names from a file (massdns/dnsx)" },
	{ "brute", C_BRUTE, cmd_brute, "wordlist x domains, wildcard filtered" },
	{ "gen", C_GEN, cmd_gen, "names from a pattern like scanner-%08x.example.net" },
	{ "ptr", C_PTR, cmd_ptr, "PTR sweep of IPv4 ranges, direct to authoritative NS" },
	{ "wildcard", C_WILDCARD, cmd_wildcard, "tell which zones answer random names" },
	{ "resolvers", C_RESOLVERS, cmd_resolvers, "keep only honest, working resolvers" },
	{ "cidr", C_CIDR, cmd_cidr, "aggregate/count/expand/split/shuffle ranges (mapcidr)" },
	{ "asn", C_ASN, cmd_asn, "ASN -> IPv4 prefixes (RIPEstat, RADB, NTT, RIPE)" },
	{ "bench", C_BENCH, cmd_bench, "benchmark the SIMD/asm kernels on every tier" },
	{ "cpu", C_CPU, cmd_cpu, "show CPU features and the selected tier" },
};

enum {
	O_RRATE = 256, O_ARATE, O_PORT, O_APORT, O_WINDOW, O_TCPT, O_RETRIES,
	O_TIMEOUT, O_MINTO, O_MAXTO, O_RATE, O_NOEDNS, O_RCVBUF, O_SNDBUF,
	O_STATS, O_LOST, O_NOLOST, O_RESPONLY, O_ALL, O_PASSES, O_PFACTOR,
	O_RESUME, O_FORCE, O_SEED, O_SIMD, O_NOAUTH, O_NOSHUF, O_MATCH,
	O_NOWILD, O_WPROBES, O_WZONES, O_SOURCES, O_MERGE, O_AGG, O_NETTO,
	O_COUNT, O_EXPAND, O_SHUFFLE, O_SPLIT, O_NXZONE, O_BASELINE, O_CHECK,
	O_REPORT, O_HELP, O_TRACE, O_PROFILE, O_TREVENTS, O_NAMESONLY, O_RCODE,
	O_NORD,
};

static const struct {
	struct option o;
	unsigned cmds;
} opt_table[] = {
	{ { "resolvers", 1, 0, 'r' }, C_DNS },
	{ { "resolver-rate", 1, 0, O_RRATE }, C_DNS },
	{ { "auth-rate", 1, 0, O_ARATE }, C_PTR },
	{ { "port", 1, 0, O_PORT }, C_DNS },
	{ { "auth-port", 1, 0, O_APORT }, C_PTR },
	{ { "threads", 1, 0, 't' }, C_DNS },
	{ { "window", 1, 0, O_WINDOW }, C_DNS },
	{ { "tcp-threads", 1, 0, O_TCPT }, C_DNS },
	{ { "retries", 1, 0, O_RETRIES }, C_DNS },
	{ { "timeout", 1, 0, O_TIMEOUT }, C_DNS },
	{ { "min-timeout", 1, 0, O_MINTO }, C_DNS },
	{ { "max-timeout", 1, 0, O_MAXTO }, C_DNS },
	{ { "rate", 1, 0, O_RATE }, C_DNS },
	{ { "no-edns", 0, 0, O_NOEDNS }, C_DNS },
	{ { "rcvbuf", 1, 0, O_RCVBUF }, C_DNS },
	{ { "sndbuf", 1, 0, O_SNDBUF }, C_DNS },
	{ { "stats", 1, 0, O_STATS }, C_DNS },
	{ { "output", 1, 0, 'o' }, C_OUT },
	{ { "lost", 1, 0, O_LOST }, C_JOB },
	{ { "no-lost", 0, 0, O_NOLOST }, C_JOB },
	{ { "json", 0, 0, 'j' }, C_JOB | C_WILDCARD | C_BENCH },
	{ { "resp-only", 0, 0, O_RESPONLY }, C_NAMES },
	{ { "names-only", 0, 0, O_NAMESONLY }, C_JOB },
	{ { "rcode", 1, 0, O_RCODE }, C_JOB },
	{ { "no-recurse", 0, 0, O_NORD }, C_JOB },
	{ { "all", 0, 0, O_ALL }, C_JOB },
	{ { "passes", 1, 0, O_PASSES }, C_JOB },
	{ { "pass-factor", 1, 0, O_PFACTOR }, C_JOB },
	{ { "resume", 0, 0, O_RESUME }, C_JOB },
	{ { "force", 0, 0, O_FORCE }, C_JOB },
	{ { "seed", 1, 0, O_SEED }, C_PTR | C_CIDR },
	{ { "simd", 1, 0, O_SIMD }, C_ALL },
	{ { "quiet", 0, 0, 'q' }, C_ALL },
	{ { "verbose", 0, 0, 'v' }, C_ALL },
	{ { "list", 1, 0, 'l' }, C_RESOLVE | C_WILDCARD | C_RESOLVERS },
	{ { "type", 1, 0, 'T' }, C_NAMES | C_WILDCARD },
	{ { "domain", 1, 0, 'd' }, C_BRUTE },
	{ { "wordlist", 1, 0, 'w' }, C_BRUTE },
	{ { "format", 1, 0, 'f' }, C_GEN },
	{ { "start", 1, 0, 's' }, C_GEN },
	{ { "end", 1, 0, 'e' }, C_GEN | C_BENCH },
	{ { "input", 1, 0, 'i' }, C_PTR | C_CIDR },
	{ { "exclude", 1, 0, 'x' }, C_PTR | C_CIDR },
	{ { "no-auth", 0, 0, O_NOAUTH }, C_PTR },
	{ { "no-shuffle", 0, 0, O_NOSHUF }, C_PTR },
	{ { "match", 1, 0, O_MATCH }, C_PTR },
	{ { "no-wildcard", 0, 0, O_NOWILD }, C_NAMES },
	{ { "wildcard-probes", 1, 0, O_WPROBES }, C_NAMES | C_WILDCARD },
	{ { "wildcard-zones", 1, 0, O_WZONES }, C_RESOLVE },
	{ { "sources", 1, 0, O_SOURCES }, C_ASN },
	{ { "merge", 1, 0, O_MERGE }, C_ASN },
	{ { "aggregate", 0, 0, O_AGG }, C_ASN | C_CIDR },
	{ { "net-timeout", 1, 0, O_NETTO }, C_ASN },
	{ { "count", 0, 0, O_COUNT }, C_CIDR },
	{ { "expand", 0, 0, O_EXPAND }, C_CIDR },
	{ { "shuffle", 0, 0, O_SHUFFLE }, C_CIDR },
	{ { "split", 1, 0, O_SPLIT }, C_CIDR },
	{ { "nx-zone", 1, 0, O_NXZONE }, C_RESOLVERS },
	{ { "baseline", 1, 0, O_BASELINE }, C_RESOLVERS },
	{ { "check", 1, 0, O_CHECK }, C_RESOLVERS },
	{ { "report", 1, 0, O_REPORT }, C_RESOLVERS },
	{ { "trace", 1, 0, O_TRACE }, C_DNS },
	{ { "profile", 0, 0, O_PROFILE }, C_DNS },
	{ { "trace-events", 1, 0, O_TREVENTS }, C_DNS },
	{ { "help", 0, 0, 'h' }, C_ALL },
};

static void usage(FILE *f, const char *cmd)
{
	if (!cmd) {
		fprintf(f, "dnsfast %s - mass DNS toolkit (C + inline asm)\n\n"
			"usage: dnsfast COMMAND [options] [args]\n\ncommands:\n",
			DNSFAST_VERSION);
		for (size_t i = 0; i < ARRAY_SIZE(commands); i++)
			fprintf(f, "  %-10s %s\n", commands[i].name, commands[i].summary);
		fprintf(f, "\n'dnsfast COMMAND --help' lists the options of a command.\n");
		return;
	}
	fprintf(f,
"usage:\n"
"  dnsfast resolve  [-l FILE] [-T A,MX,...]\n"
"  dnsfast brute    -w WORDLIST -d DOMAIN[,DOMAIN|FILE] [-T TYPES]\n"
"  dnsfast gen      -f 'scanner-%%08x.example.net' [-s START] -e END\n"
"  dnsfast ptr      RANGE|FILE... [-i FILE] [-x RANGE|FILE]\n"
"  dnsfast wildcard ZONE... | -l FILE\n"
"  dnsfast resolvers -l FILE | LIST\n"
"  dnsfast cidr     [RANGE|FILE...] [--count|--expand|--shuffle|--split N]\n"
"  dnsfast asn      AS63949 [AS...] [--sources ripestat,radb,ntt,ripe]\n"
"  dnsfast bench | cpu\n"
"\n"
"servers:\n"
"  -r, --resolvers SPEC    'public' (12 built-in), a file, or ip[:port],...\n"
"      --resolver-rate Q   ceiling per resolver, q/s, 0 = none (3000)\n"
"      --auth-rate Q       ceiling per authoritative server (1000)\n"
"      --port N / --auth-port N   default ports (53)\n"
"engine:\n"
"  -t, --threads N         worker threads (CPU count, max 16)\n"
"      --window N          queries in flight per worker (8192)\n"
"      --retries N         re-sends per task, other server each time (6)\n"
"      --timeout MS        first timeout before RTT is known (1000)\n"
"      --min-timeout MS / --max-timeout MS   adaptive RTO clamp (150/4000)\n"
"      --rate Q            global ceiling, q/s (none)\n"
"      --tcp-threads N     TCP fallback threads for TC=1 (2)\n"
"      --no-edns           no EDNS0 OPT record\n"
"      --rcvbuf B / --sndbuf B   socket buffers (8 MiB / 4 MiB)\n"
"      --stats SEC         progress interval, 0 = off (5)\n"
"output and jobs:\n"
"  -o, --output FILE       results (default stdout); enables .ckpt and .lost\n"
"      --lost FILE / --no-lost   unanswered tasks (default FILE.lost)\n"
"  -j, --json              JSON Lines (dnsx-style fields)\n"
"      --resp-only         only the record data column\n"
"      --names-only        only names that resolved (ptr: only PTR names)\n"
"      --rcode LIST        only these results: NOERROR,NODATA,NXDOMAIN, and\n"
"                          final SERVFAIL,REFUSED,TIMEOUT (e.g. takeover hunting)\n"
"      --no-recurse        RD=0 also to resolvers (cache snooping)\n"
"      --all               also print NXDOMAIN / NODATA results\n"
"      --passes N          re-run unanswered tasks (1; ptr: 3)\n"
"      --pass-factor F     rate multiplier per extra pass (0.5)\n"
"      --resume / --force  continue an interrupted job / start over\n"
"inputs:\n"
"  -l, --list FILE         names (resolve), zones (wildcard), resolvers\n"
"  -T, --type LIST         record types (A)\n"
"  -d, --domain LIST|FILE  zones for brute (repeatable)\n"
"  -w, --wordlist FILE     labels for brute\n"
"  -f, --format PAT -s N -e N   gen pattern and range [START, END)\n"
"  -i, --input FILE / -x, --exclude RANGE|FILE   ranges for ptr and cidr\n"
"      --no-auth           ptr through the resolvers only\n"
"      --no-shuffle        ptr in address order\n"
"      --match REGEX       ptr: print only PTR names matching (POSIX ERE)\n"
"      --seed N            permutation seed (ptr, cidr --shuffle)\n"
"      --no-wildcard / --wildcard-probes N / --wildcard-zones FILE\n"
"asn:  --sources LIST (ripestat,radb,ntt) --merge first|union --aggregate\n"
"      --net-timeout MS (15000)\n"
"cidr: --aggregate (default) --count --expand --shuffle --split PREFIXLEN\n"
"resolvers: --nx-zone LIST (invalid,iana.org) --baseline LIST (1.1.1.1,8.8.8.8,9.9.9.9)\n"
"      --check NAMES (one.one.one.one,dns.google) --report FILE\n"
"misc: --simd scalar|sse2|avx2|avx512|auto  -q quiet  -v verbose\n"
"trace builds (make prof / trace / tsan):\n"
"      --trace FILE        Chrome trace JSON of every thread (ui.perfetto.dev)\n"
"      --profile           time per thread and event at exit\n"
"      --trace-events N    events kept per thread (262144)\n"
"\n"
"exit: 0 ok, 2 some tasks unanswered, 1 error, 130 interrupted (--resume)\n");
}

/* ---------------------------------------------------------------------- */
/* Signals                                                                */
/* ---------------------------------------------------------------------- */

static void on_signal(int sig)
{
	static const char m1[] = "\ndnsfast: stopping: finishing queries in flight "
				 "(signal again to stop now)\n";
	static const char m2[] = "\ndnsfast: stopping now\n";
	int lvl = __atomic_load_n(&g_stop, __ATOMIC_RELAXED);

	(void)sig;
	if (lvl == 0) {
		__atomic_store_n(&g_stop, 1, __ATOMIC_RELAXED);
		if (write(STDERR_FILENO, m1, sizeof(m1) - 1) < 0)
			return;
	} else {
		__atomic_store_n(&g_stop, 2, __ATOMIC_RELAXED);
		if (write(STDERR_FILENO, m2, sizeof(m2) - 1) < 0)
			return;
	}
}

static void install_signals(void)
{
	struct sigaction sa = { 0 };

	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
}

/* ---------------------------------------------------------------------- */
/* Argument helpers                                                       */
/* ---------------------------------------------------------------------- */

static __noreturn void bad_arg(const char *opt, const char *v, const char *want)
{
	die("--%s: '%s' is not %s", opt, v, want);
}

static uint64_t num(const char *opt, const char *v, uint64_t lo, uint64_t hi)
{
	char *end;
	unsigned long long x;

	errno = 0;
	x = strtoull(v, &end, 0);
	if (errno || *end || end == v || *v == '-' || x < lo || x > hi) {
		char want[96];

		snprintf(want, sizeof(want), "an integer in [%llu, %llu]",
			 (unsigned long long)lo, (unsigned long long)hi);
		bad_arg(opt, v, want);
	}
	return x;
}

static double fnum(const char *opt, const char *v, double lo, double hi)
{
	char *end;
	double x;

	errno = 0;
	x = strtod(v, &end);
	if (errno || *end || end == v || !(x >= lo && x <= hi))
		bad_arg(opt, v, "a number in range");
	return x;
}

static void push(char ***arr, int *n, const char *s)
{
	*arr = xrealloc(*arr, (size_t)(*n + 1) * sizeof(**arr));
	(*arr)[(*n)++] = xstrdup(s);
}

static void free_list(char **v, int n)
{
	for (int i = 0; i < n; i++)
		free(v[i]);
	free(v);
}

/* Release what option parsing allocated, so a leak checker sees a clean exit. */
static void opts_free(struct opts *o)
{
	free_list(o->inputs, o->ninputs);
	free_list(o->excludes, o->nex);
	free_list(o->domains, o->nd);
	for (int i = 0; i < o->nrcodes; i++)
		free(o->rcodes[i]);
	if (o->have_re)
		regfree(&o->re);
}

static void parse_types(struct opts *o, const char *v)
{
	char *copy = xstrdup(v), *save = NULL;

	o->nt = 0;
	for (char *t = strtok_r(copy, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
		int ty = dns_type_parse(t);

		if (ty < 0 || ty == DNS_T_OPT)
			die("--type: unknown record type '%s'", t);
		if (o->nt == MAX_TYPES)
			die("--type: at most %d types", MAX_TYPES);
		o->types[o->nt++] = (uint16_t)ty;
	}
	free(copy);
	if (!o->nt)
		die("--type: empty list");
}

/* -d accepts a comma list or a file of zones */
static void parse_domains(struct opts *o, const char *v)
{
	struct stat st;

	if (stat(v, &st) == 0 && S_ISREG(st.st_mode)) {
		struct lreader lr;
		const char *line;
		size_t len;

		if (lr_open(&lr, v))
			exit(1);
		while (lr_next(&lr, &line, &len) > 0) {
			size_t tl;
			const char *t = tok_first(line, len, &tl);
			char buf[300];

			if (!tl || *t == '#' || tl >= sizeof(buf))
				continue;
			memcpy(buf, t, tl);
			buf[tl] = 0;
			push(&o->domains, &o->nd, buf);
		}
		lr_close(&lr);
		return;
	}
	char *copy = xstrdup(v), *save = NULL;

	for (char *t = strtok_r(copy, ",", &save); t; t = strtok_r(NULL, ",", &save))
		if (*t)
			push(&o->domains, &o->nd, t);
	free(copy);
}

static void defaults(struct opts *o)
{
	memset(o, 0, sizeof(*o));
	engine_cfg_defaults(&o->ec);
	o->resolvers = "public";
	o->resolver_rate = 3000;
	o->auth_rate = 1000;
	o->port = 53;
	o->auth_port = 53;
	o->passes = 0;		/* 0 = command default */
	o->pass_factor = 0.5;
	o->types[0] = DNS_T_A;
	o->nt = 1;
	o->wild_probes = 4;
	o->sources = "ripestat,radb,ntt";
	o->merge = "first";
	o->net_timeout = 15000;
	o->cidr_op = CIDR_AGGREGATE;
	o->nx_zone = "invalid,iana.org";
	o->baseline = "1.1.1.1,8.8.8.8,9.9.9.9";
	o->checks = "one.one.one.one,dns.google";
}

int main(int argc, char **argv)
{
	struct option lopts[ARRAY_SIZE(opt_table) + 1];
	char sopts[128];
	size_t sl = 0;
	struct opts o;
	unsigned cid = 0;
	int (*fn)(struct opts *) = NULL;
	int c, rc;

	defaults(&o);
	if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help") ||
	    !strcmp(argv[1], "help")) {
		usage(stdout, argc > 2 ? argv[2] : NULL);
		return argc < 2 ? 1 : 0;
	}
	if (!strcmp(argv[1], "--version") || !strcmp(argv[1], "version")) {
		arch_init(NULL);
		printf("dnsfast %s (%s build, gcc %s, %s, tls %s, tracing %s)\n",
		       DNSFAST_VERSION, DNSFAST_BUILD, __VERSION__, arch->name,
#ifdef DNSFAST_NO_TLS
		       "no",
#else
		       "yes",
#endif
#ifdef DNSFAST_TRACE
		       "yes"
#else
		       "no"
#endif
		       );
		return 0;
	}
	for (size_t i = 0; i < ARRAY_SIZE(commands); i++) {
		if (!strcmp(argv[1], commands[i].name)) {
			cid = commands[i].id;
			fn = commands[i].fn;
			o.cmd = commands[i].name;
		}
	}
	if (!fn) {
		fprintf(stderr, "dnsfast: unknown command '%s'\n\n", argv[1]);
		usage(stderr, NULL);
		return 1;
	}

	for (size_t i = 0; i < ARRAY_SIZE(opt_table); i++) {
		lopts[i] = opt_table[i].o;
		if (lopts[i].val < 256) {
			sopts[sl++] = (char)lopts[i].val;
			if (lopts[i].has_arg)
				sopts[sl++] = ':';
		}
	}
	memset(&lopts[ARRAY_SIZE(opt_table)], 0, sizeof(lopts[0]));
	sopts[sl] = 0;

	argc--;
	argv++;
	opterr = 0;
	while ((c = getopt_long(argc, argv, sopts, lopts, NULL)) != -1) {
		const char *name = NULL;

		if (c == '?' || c == ':')
			die("%s: unknown option or missing argument (see dnsfast %s --help)",
			    argv[optind - 1], o.cmd);
		for (size_t i = 0; i < ARRAY_SIZE(opt_table); i++) {
			if (opt_table[i].o.val == c) {
				name = opt_table[i].o.name;
				if (!(opt_table[i].cmds & cid))
					die("--%s does not apply to '%s'", name, o.cmd);
			}
		}
		switch (c) {
		case 'h': usage(stdout, o.cmd); return 0;
		case 'r': o.resolvers = optarg; break;
		case O_RRATE: o.resolver_rate = fnum(name, optarg, 0, 1e7); break;
		case O_ARATE: o.auth_rate = fnum(name, optarg, 0, 1e7); break;
		case O_PORT: o.port = (uint16_t)num(name, optarg, 1, 65535); break;
		case O_APORT: o.auth_port = (uint16_t)num(name, optarg, 1, 65535); break;
		case 't': o.ec.threads = (int)num(name, optarg, 1, 256); break;
		case O_WINDOW: o.ec.window = (int)num(name, optarg, 1, 16384); break;
		case O_TCPT: o.ec.tcp_threads = (int)num(name, optarg, 1, 64); break;
		case O_RETRIES: o.ec.retries = (int)num(name, optarg, 0, 50); break;
		case O_TIMEOUT: o.ec.timeout_ms = (uint32_t)num(name, optarg, 10, 8000); break;
		case O_MINTO: o.ec.min_rto_ms = (uint32_t)num(name, optarg, 10, 8000); break;
		case O_MAXTO: o.ec.max_rto_ms = (uint32_t)num(name, optarg, 10, 8000); break;
		case O_RATE: o.ec.rate = fnum(name, optarg, 0, 1e8); break;
		case O_NOEDNS: o.ec.edns = false; break;
		case O_RCVBUF: o.ec.rcvbuf = (int)num(name, optarg, 0, 1 << 30); break;
		case O_SNDBUF: o.ec.sndbuf = (int)num(name, optarg, 0, 1 << 30); break;
		case O_STATS: o.ec.stats_sec = (unsigned)num(name, optarg, 0, 86400); break;
		case 'o': o.out = optarg; break;
		case O_LOST: o.lost = optarg; break;
		case O_NOLOST: o.no_lost = true; break;
		case 'j': o.json = true; break;
		case O_RESPONLY: o.resp_only = true; break;
		case O_NAMESONLY: o.names_only = true; break;
		case O_NORD: o.ec.no_rd = true; break;
		case O_RCODE: {
			char *copy = xstrdup(optarg), *save = NULL;

			for (char *t = strtok_r(copy, ",", &save); t && o.nrcodes < 8;
			     t = strtok_r(NULL, ",", &save)) {
				static const char *const ok[] = { "NOERROR", "NODATA",
					"NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR",
					"NOTIMP", "TIMEOUT", "TCP" };
				bool known = false;

				for (size_t i = 0; i < ARRAY_SIZE(ok); i++)
					known |= !strcasecmp(t, ok[i]);
				if (!known)
					die("--rcode: unknown status '%s' (NOERROR, NODATA, "
					    "NXDOMAIN, SERVFAIL, REFUSED, FORMERR, NOTIMP, "
					    "TIMEOUT)", t);
				o.rcodes[o.nrcodes++] = xstrdup(t);
			}
			free(copy);
			break;
		}
		case O_ALL: o.all = true; break;
		case O_PASSES: o.passes = (int)num(name, optarg, 1, 10); break;
		case O_PFACTOR: o.pass_factor = fnum(name, optarg, 0.01, 1.0); break;
		case O_RESUME: o.resume = true; break;
		case O_FORCE: o.force = true; break;
		case O_SEED: o.seed = num(name, optarg, 0, UINT64_MAX); o.seed_set = true; break;
		case O_SIMD: o.simd = optarg; break;
		case 'q': g_log_level = LOG_WARN; o.ec.stats_sec = 0; break;
		case 'v': g_log_level = LOG_DEBUG; break;
		case 'l': o.list = optarg; break;
		case 'T': parse_types(&o, optarg); break;
		case 'd': parse_domains(&o, optarg); break;
		case 'w': o.wordlist = optarg; break;
		case 'f': o.pattern = optarg; break;
		case 's': o.start = num(name, optarg, 0, UINT64_MAX - 1); break;
		case 'e': o.end = num(name, optarg, 1, UINT64_MAX); o.end_set = true; break;
		case 'i': push(&o.inputs, &o.ninputs, optarg); break;
		case 'x': push(&o.excludes, &o.nex, optarg); break;
		case O_NOAUTH: o.no_auth = true; break;
		case O_NOSHUF: o.no_shuffle = true; break;
		case O_MATCH: o.match = optarg; break;
		case O_NOWILD: o.no_wildcard = true; break;
		case O_WPROBES: o.wild_probes = (int)num(name, optarg, 1, 64); break;
		case O_WZONES: o.wild_zones = optarg; break;
		case O_SOURCES: o.sources = optarg; break;
		case O_MERGE: o.merge = optarg; break;
		case O_AGG: o.aggregate = true; o.cidr_op = CIDR_AGGREGATE; break;
		case O_NETTO: o.net_timeout = (int)num(name, optarg, 100, 600000); break;
		case O_COUNT: o.cidr_op = CIDR_COUNT; break;
		case O_EXPAND: o.cidr_op = CIDR_EXPAND; break;
		case O_SHUFFLE: o.cidr_op = CIDR_SHUFFLE; break;
		case O_SPLIT: o.cidr_op = CIDR_SPLIT;
			o.split = (int)num(name, optarg, 0, 32); break;
		case O_NXZONE: o.nx_zone = optarg; break;
		case O_BASELINE: o.baseline = optarg; break;
		case O_CHECK: o.checks = optarg; break;
		case O_REPORT: o.report = optarg; break;
		case O_TRACE: o.trace_path = optarg; break;
		case O_PROFILE: o.profile = true; break;
		case O_TREVENTS: o.trace_events = num(name, optarg, 1024, 1ULL << 28); break;
		default: die("internal: option %d", c);
		}
	}
	for (int i = optind; i < argc; i++)
		push(&o.inputs, &o.ninputs, argv[i]);

	if (o.ec.min_rto_ms > o.ec.max_rto_ms)
		die("--min-timeout must not exceed --max-timeout");
	if (o.resume && o.force)
		die("--resume and --force exclude each other");
	if (o.names_only && (o.resp_only || o.all))
		die("--names-only excludes --resp-only and --all");
	if (!o.passes)
		o.passes = cid == C_PTR ? 3 : 1;
	if (o.match) {
		int e = regcomp(&o.re, o.match, REG_EXTENDED | REG_NOSUB | REG_ICASE);

		if (e) {
			char msg[128];

			regerror(e, &o.re, msg, sizeof(msg));
			die("--match: %s", msg);
		}
		o.have_re = true;
	}
	if (arch_init(o.simd))
		die("--simd %s: unknown tier or not supported by this CPU/OS "
		    "(see dnsfast cpu)", o.simd);
	dns_init();
	install_signals();
#ifdef DNSFAST_TRACE
	if (o.trace_path || o.profile) {
		g_trace_on = true;
		if (o.trace_events)
			trace_set_capacity(o.trace_events);
		TRACE_THREAD("main");
	}
#else
	if (o.trace_path || o.profile || o.trace_events)
		die("this binary was built without tracing: use 'make prof' "
		    "(optimised) or 'make trace' (ASan+UBSan) and run "
		    "build-prof/dnsfast or build-trace/dnsfast");
#endif

	rc = fn(&o);
	if (__atomic_load_n(&g_epipe, __ATOMIC_RELAXED))
		rc = 141;
#ifdef DNSFAST_TRACE
	if (o.profile)
		trace_profile(stderr);
	if (o.trace_path && trace_dump(o.trace_path) && !rc)
		rc = 1;
#endif
	opts_free(&o);
	return rc;
}
