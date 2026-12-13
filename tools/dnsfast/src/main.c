// SPDX-License-Identifier: MIT
/*
 * main.c - command line front end of dnsfast.
 *
 * Exit status: 0 all answered, 2 some tasks unanswered (see the .lost file)
 * or nothing passed, 1 usage or runtime error, 130 interrupted (resume
 * with --resume).
 */
#include "app.h"

#include <ctype.h>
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
	O_NORD, O_NONXCUT, O_NXAUDIT, O_STATSFILE, O_NOLAMECUT, O_LAMEAUDIT,
	O_EVENTS, O_EVSAMPLE, O_CKPTWIN, O_SFRETRIES, O_NOTCPPIPE,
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
	{ { "servfail-retries", 1, 0, O_SFRETRIES }, C_DNS },
	{ { "timeout", 1, 0, O_TIMEOUT }, C_DNS },
	{ { "min-timeout", 1, 0, O_MINTO }, C_DNS },
	{ { "max-timeout", 1, 0, O_MAXTO }, C_DNS },
	{ { "rate", 1, 0, O_RATE }, C_DNS },
	{ { "no-edns", 0, 0, O_NOEDNS }, C_DNS },
	{ { "rcvbuf", 1, 0, O_RCVBUF }, C_DNS },
	{ { "sndbuf", 1, 0, O_SNDBUF }, C_DNS },
	{ { "stats", 1, 0, O_STATS }, C_DNS },
	{ { "stats-file", 1, 0, O_STATSFILE }, C_DNS },
	{ { "events", 1, 0, O_EVENTS }, C_DNS },
	{ { "events-sample", 1, 0, O_EVSAMPLE }, C_DNS },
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
	{ { "ckpt-window", 1, 0, O_CKPTWIN }, C_JOB },
	{ { "resume", 0, 0, O_RESUME }, C_JOB },
	{ { "force", 0, 0, O_FORCE }, C_OUT },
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
	{ { "no-nx-cut", 0, 0, O_NONXCUT }, C_PTR },
	{ { "nx-audit", 1, 0, O_NXAUDIT }, C_PTR },
	{ { "no-lame-cut", 0, 0, O_NOLAMECUT }, C_PTR },
	{ { "no-tcp-pipeline", 0, 0, O_NOTCPPIPE }, C_PTR },
	{ { "lame-audit", 1, 0, O_LAMEAUDIT }, C_PTR },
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
"  dnsfast resolve  [-l] FILE [-T A,MX,...]\n"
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
"      --no-tcp-pipeline   ptr: no pipelined TCP to authoritative servers\n"
"                          that answer TC=1 (RRL slips): retry over UDP\n"
"      --port N / --auth-port N   default ports (53)\n"
"engine:\n"
"  -t, --threads N         worker threads (usable CPUs, max 16)\n"
"      --window N          queries in flight per worker (8192)\n"
"      --retries N         re-sends per task, other server each time (6)\n"
"      --servfail-retries N   of them after SERVFAIL (as --retries; the NS\n"
"                          discovery uses 1): then fallback or lost\n"
"      --timeout MS        first timeout before RTT is known (1000)\n"
"      --min-timeout MS / --max-timeout MS   adaptive RTO clamp (150/4000)\n"
"      --rate Q            global ceiling, q/s (none)\n"
"      --tcp-threads N     TCP fallback threads for TC=1 (2)\n"
"      --no-edns           no EDNS0 OPT record\n"
"      --rcvbuf B / --sndbuf B   socket buffers (8 MiB / 4 MiB)\n"
"      --stats SEC         progress interval, 0 = off (5)\n"
"      --stats-file FILE   JSON snapshot every --stats SEC (5 if off): rates,\n"
"                          queues, busiest servers and sets, what holds the\n"
"                          checkpoint (-v also logs that)\n"
"      --events FILE       append every step of a sample of tasks: taken, sent\n"
"                          to, reply, timeout, retry, fallback, TCP, cut, done\n"
"      --events-sample N   1 task in N (10000; 1 = all)\n"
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
"      --ckpt-window N     units done past the checkpoint while one is slow\n"
"                          (1048576; 65536..67108864, rounded up to 2^k;\n"
"                          a crash redoes at most that many)\n"
"      --resume / --force  continue an interrupted job / start over\n"
"                          (--force also allows overwriting -o, --report, --trace)\n"
"inputs:\n"
"  -l, --list FILE         names (resolve), zones (wildcard), resolvers\n"
"  -T, --type LIST         record types (A)\n"
"  -d, --domain LIST|FILE  zones for brute (repeatable)\n"
"  -w, --wordlist FILE     labels for brute\n"
"  -f, --format PAT -s N -e N   gen pattern and range [START, END)\n"
"  -i, --input FILE / -x, --exclude RANGE|FILE   ranges for ptr and cidr\n"
"      --no-auth           ptr through the resolvers only\n"
"      --no-nx-cut         ptr: also ask addresses whose /24 is NXDOMAIN\n"
"      --nx-audit N        ptr: ask 1 in N of them anyway as a check (256, 0 = none)\n"
"      --no-lame-cut       ptr: also ask addresses whose /24 has no working server\n"
"                          (NS query and a PTR probe failed; else lost as \"lame\")\n"
"      --lame-audit N      ptr: ask 1 in N of them anyway as a check (256, 0 = none)\n"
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

/* Set by SIGINT/SIGTERM/SIGHUP only: internal stops (no server answered,
 * a write error) also raise g_stop, and must keep their own exit code. */
static volatile sig_atomic_t g_signaled;

static void on_signal(int sig)
{
	static const char m1[] = "\ndnsfast: stopping: finishing queries in flight "
				 "(signal again to stop now)\n";
	static const char m2[] = "\ndnsfast: stopping now\n";
	int lvl = __atomic_load_n(&g_stop, __ATOMIC_RELAXED);

	(void)sig;
	g_signaled = 1;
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

/*
 * Numbers are decimal, or hexadecimal with an explicit 0x. strtoull's base 0
 * is not used: it reads "053" as octal 43, a classic way to scan the wrong
 * port. Signs, spaces and anything after the digits are rejected.
 */
static bool parse_u64(const char *v, uint64_t *out)
{
	const char *p = v;
	int base = 10;
	char *end;

	if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		base = 16;
		p += 2;
		if (!isxdigit((unsigned char)*p))
			return false;
	} else if (!isdigit((unsigned char)*p)) {
		return false;
	}
	errno = 0;
	*out = strtoull(p, &end, base);
	return !errno && !*end;
}

static uint64_t num(const char *opt, const char *v, uint64_t lo, uint64_t hi)
{
	uint64_t x;

	if (!parse_u64(v, &x) || x < lo || x > hi) {
		char want[96];

		snprintf(want, sizeof(want), "an integer in [%llu, %llu]",
			 (unsigned long long)lo, (unsigned long long)hi);
		bad_arg(opt, v, want);
	}
	return x;
}

/* Decimal only: no sign, no hex float, no "inf"/"nan", nothing after it. */
static double fnum(const char *opt, const char *v, double lo, double hi)
{
	char *end;
	double x;
	char want[96];

	snprintf(want, sizeof(want), "a decimal number in [%g, %g]", lo, hi);
	if (!(isdigit((unsigned char)v[0]) ||
	      (v[0] == '.' && isdigit((unsigned char)v[1]))) || strpbrk(v, "xX"))
		bad_arg(opt, v, want);
	errno = 0;
	x = strtod(v, &end);
	if (errno || *end || !(x >= lo && x <= hi))
		bad_arg(opt, v, want);
	return x;
}

/* q/s ceilings: 0 is "no limit"; below 1 q/s a run would just stall. */
static double rate_arg(const char *opt, const char *v, double hi)
{
	double x = fnum(opt, v, 0, hi);

	if (x > 0 && x < 1)
		bad_arg(opt, v, "0 (no limit) or at least 1 q/s");
	return x;
}

/* Socket buffers: 0 keeps the default; the kernel needs at least a page. */
static int buf_arg(const char *opt, const char *v)
{
	uint64_t x = num(opt, v, 0, 1 << 30);

	if (x && x < 4096)
		bad_arg(opt, v, "0 (default) or at least 4096 bytes");
	return (int)x;
}

/*
 * split_list() - comma list with strict items: no empty item ("a,,b",
 * "a,", ",a") and no item twice (case-insensitive). @fn is called per item.
 */
static void split_list(const char *opt, const char *v, void (*fn)(void *, const char *),
		       void *ctx)
{
	char *copy = xstrdup(v);
	char *items[256];
	int n = 0;
	char *p = copy;

	for (;;) {
		char *c = strchr(p, ',');

		if (c)
			*c = 0;
		if (!*p)
			die("--%s: empty item in '%s'", opt, v);
		for (int i = 0; i < n; i++)
			if (!strcasecmp(items[i], p))
				die("--%s: '%s' is listed twice", opt, p);
		if (n == (int)ARRAY_SIZE(items))
			die("--%s: more than %zu items", opt, ARRAY_SIZE(items));
		items[n++] = p;
		fn(ctx, p);
		if (!c)
			break;
		p = c + 1;
	}
	free(copy);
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

static void type_item(void *ctx, const char *t)
{
	struct opts *o = ctx;
	int ty = dns_type_parse(t);

	if (ty < 0 || ty == DNS_T_OPT)
		die("--type: unknown record type '%s'", t);
	for (int i = 0; i < o->nt; i++)
		if (o->types[i] == ty)
			die("--type: '%s' is listed twice", t);
	if (o->nt == MAX_TYPES)
		die("--type: at most %d types", MAX_TYPES);
	o->types[o->nt++] = (uint16_t)ty;
}

static void parse_types(struct opts *o, const char *v)
{
	o->nt = 0;
	split_list("type", v, type_item, o);
}

static void rcode_item(void *ctx, const char *t)
{
	static const char *const ok[] = { "NOERROR", "NODATA", "NXDOMAIN",
		"SERVFAIL", "REFUSED", "FORMERR", "NOTIMP", "TIMEOUT", "TCP" };
	struct opts *o = ctx;
	bool known = false;

	for (size_t i = 0; i < ARRAY_SIZE(ok); i++)
		known |= !strcasecmp(t, ok[i]);
	if (!known)
		die("--rcode: unknown status '%s' (NOERROR, NODATA, NXDOMAIN, "
		    "SERVFAIL, REFUSED, FORMERR, NOTIMP, TIMEOUT, TCP)", t);
	for (int i = 0; i < o->nrcodes; i++)
		if (!strcasecmp(o->rcodes[i], t))
			die("--rcode: '%s' is listed twice", t);
	o->rcodes[o->nrcodes++] = xstrdup(t);	/* at most ARRAY_SIZE(ok) */
}

/* --check / --nx-zone: DNS names, at most @max of them */
struct name_list {
	const char *opt;
	int n, max;
};

static void name_item(void *ctx, const char *t)
{
	struct name_list *l = ctx;

	if (++l->n > l->max)
		die("--%s: at most %d names", l->opt, l->max);
}

/* The names themselves are checked after arch_init(): name_to_wire() needs it. */
static void name_check(void *ctx, const char *t)
{
	uint8_t w[WIRE_BUF];

	if (name_to_wire(t, strlen(t), w) <= 1)
		die("--%s: '%s' is not a domain name", (const char *)ctx, t);
}

static void source_item(void *ctx, const char *t)
{
	static const char *const ok[] = { "ripestat", "radb", "ntt", "ripe" };

	(void)ctx;
	for (size_t i = 0; i < ARRAY_SIZE(ok); i++)
		if (!strcmp(t, ok[i]))
			return;
	die("--sources: unknown source '%s' (ripestat, radb, ntt, ripe)", t);
}

static void domain_item(void *ctx, const char *t)
{
	struct opts *o = ctx;

	push(&o->domains, &o->nd, t);
}

/* zone files given with -d, for the path check (argv strings) */
static const char **domain_files;
static int n_domain_files;

/* -d accepts a comma list or a file of zones */
static void parse_domains(struct opts *o, const char *v)
{
	struct stat st;

	if (stat(v, &st) == 0 && S_ISREG(st.st_mode)) {
		struct lreader lr;
		const char *line;
		size_t len;
		unsigned long ln = 0;

		if (lr_open(&lr, v))
			exit(1);
		domain_files = xrealloc(domain_files, (size_t)(n_domain_files + 1) *
					sizeof(*domain_files));
		domain_files[n_domain_files++] = v;
		while (lr_next(&lr, &line, &len) > 0) {
			size_t tl;
			const char *t = tok_first(line, len, &tl);
			char buf[300];

			ln++;
			if (!tl || *t == '#')
				continue;
			if (tl >= sizeof(buf))
				die("--domain %s: line %lu is longer than a domain name can be", v, ln);
			memcpy(buf, t, tl);
			buf[tl] = 0;
			push(&o->domains, &o->nd, buf);
		}
		lr_close(&lr);
		return;
	}
	if (strchr(v, '/'))
		die("--domain %s: no such file (a zone name has no '/')", v);
	split_list("domain", v, domain_item, o);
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
	o->nx_audit = 256;
	o->lame_audit = 256;
	o->events_sample = 10000;
	o->ckpt_window = 1u << 20;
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

/* ---------------------------------------------------------------------- */
/* Input and output paths                                                 */
/* ---------------------------------------------------------------------- */

struct pref {
	const char *opt, *path;
	bool out;
	char *canon;		/* realpath, or realpath(dir) + "/" + base */
	struct stat st;
	bool exists;
};

static char *canon_path(const char *p)
{
	char *r = realpath(p, NULL), *dir, *slash, *d;
	size_t n;

	if (r)
		return r;
	dir = xstrdup(p);
	slash = strrchr(dir, '/');
	if (slash == dir)
		d = realpath("/", NULL);
	else if (slash) {
		*slash = 0;
		d = realpath(dir, NULL);
	} else {
		d = realpath(".", NULL);
	}
	if (!d) {
		free(dir);
		return xstrdup(p);
	}
	n = strlen(d) + strlen(slash ? slash + 1 : p) + 2;
	r = xmalloc(n);
	snprintf(r, n, "%s/%s", d, slash ? slash + 1 : p);
	free(d);
	free(dir);
	return r;
}

static int add_ref(struct pref *v, int n, const char *opt, const char *path, bool out)
{
	if (!path || !strcmp(path, "-"))
		return n;
	v[n].opt = opt;
	v[n].path = path;
	v[n].out = out;
	v[n].exists = stat(path, &v[n].st) == 0;
	v[n].canon = canon_path(path);
	return n + 1;
}

/* An existing regular file (ranges and resolver specs may be text instead). */
static bool is_file(const char *p)
{
	struct stat st;

	return p && strcmp(p, "-") && stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

static char *with_suffix(const char *p, const char *sfx)
{
	size_t n = strlen(p) + strlen(sfx) + 1;
	char *r = xmalloc(n);

	snprintf(r, n, "%s%s", p, sfx);
	return r;
}

/*
 * check_paths() - no output may be an input or another output.
 *
 * Writing a file that is also being read truncates it under the reader's
 * mmap (SIGBUS) or destroys the input; two outputs on one file interleave
 * or overwrite each other. Paths are compared by device and inode when the
 * file exists (hard and symbolic links included) and by canonical path when
 * it does not. Devices and FIFOs are streams and are left alone. Every
 * output directory must also be writable before any work starts.
 */
static void check_paths(struct opts *o, unsigned cid)
{
	/* every input and output path: no fixed limit (65 -i files once slipped by) */
	struct pref *v = xcalloc((size_t)(16 + n_domain_files + o->ninputs + o->nex),
				 sizeof(*v));
	int n = 0;
	char *lost = NULL, *ckpt = NULL, *nscache = NULL;
	bool job = cid & C_JOB, file_out = o->out && strcmp(o->out, "-");

	if (o->lost && !strcmp(o->lost, "-"))
		die("--lost cannot be stdout: unanswered names would mix with the results");
	if (o->report && !strcmp(o->report, "-"))
		die("--report needs a file name");
	if (o->trace_path && !strcmp(o->trace_path, "-"))
		die("--trace needs a file name");
	if (o->ec.stats_file && !strcmp(o->ec.stats_file, "-"))
		die("--stats-file needs a file name (it is replaced, not appended to)");
	if (o->events && !strcmp(o->events, "-"))
		die("--events needs a file name");
	if (cid & (C_RESOLVE | C_WILDCARD | C_RESOLVERS))
		n = add_ref(v, n, "--list", o->list, false);
	n = add_ref(v, n, "--wordlist", o->wordlist, false);
	n = add_ref(v, n, "--wildcard-zones", o->wild_zones, false);
	for (int i = 0; i < n_domain_files; i++)
		n = add_ref(v, n, "--domain", domain_files[i], false);
	if (cid & (C_PTR | C_CIDR | C_RESOLVERS))
		for (int i = 0; i < o->ninputs; i++)
			if (is_file(o->inputs[i]))
				n = add_ref(v, n, "input", o->inputs[i], false);
	for (int i = 0; i < o->nex; i++)
		if (is_file(o->excludes[i]))
			n = add_ref(v, n, "--exclude", o->excludes[i], false);
	if (is_file(o->resolvers))
		n = add_ref(v, n, "--resolvers", o->resolvers, false);
	if (is_file(o->baseline))
		n = add_ref(v, n, "--baseline", o->baseline, false);

	n = add_ref(v, n, "--output", file_out ? o->out : NULL, true);
	if (job && file_out && !is_file(o->out) && !access(o->out, F_OK))
		file_out = false;	/* a device or FIFO: no files next to it */
	if (job && file_out) {
		ckpt = with_suffix(o->out, ".ckpt");
		n = add_ref(v, n, "checkpoint", ckpt, true);
		if (cid == C_PTR && !o->no_auth) {
			nscache = with_suffix(o->out, ".authns");
			n = add_ref(v, n, "NS discovery cache", nscache, true);
		}
		if (!o->no_lost && !o->lost) {
			lost = with_suffix(o->out, ".lost");
			n = add_ref(v, n, "lost file", lost, true);
		}
	}
	if (job && !o->no_lost)
		n = add_ref(v, n, "--lost", o->lost, true);
	n = add_ref(v, n, "--report", o->report, true);
	n = add_ref(v, n, "--trace", o->trace_path, true);
	n = add_ref(v, n, "--stats-file", o->ec.stats_file, true);
	n = add_ref(v, n, "--events", o->events, true);

	for (int i = 0; i < n; i++) {
		if (!v[i].out)
			continue;
		if (v[i].exists && S_ISDIR(v[i].st.st_mode))
			die("%s %s is a directory", v[i].opt, v[i].path);

		if (v[i].exists ? access(v[i].path, W_OK) : 0) {
			die("%s %s: %s", v[i].opt, v[i].path, strerror(errno));
		} else if (!v[i].exists) {
			char *dir = xstrdup(v[i].canon), *sl = strrchr(dir, '/');

			if (sl)
				sl[sl == dir] = 0;
			if (access(sl ? dir : ".", W_OK))
				die("%s %s: directory %s: %s", v[i].opt, v[i].path,
				    sl ? dir : ".", strerror(errno));
			free(dir);
		}
		for (int k = 0; k < n; k++) {
			bool same;

			if (k == i || (v[k].out && k < i))
				continue;	/* each output pair once */
			if (v[i].exists && v[k].exists) {
				if (!S_ISREG(v[i].st.st_mode) || !S_ISREG(v[k].st.st_mode))
					continue;
				same = v[i].st.st_dev == v[k].st.st_dev &&
				       v[i].st.st_ino == v[k].st.st_ino;
			} else {
				same = !strcmp(v[i].canon, v[k].canon);
			}
			if (same)
				die("%s and %s are the same file (%s): the %s would be "
				    "destroyed", v[i].opt, v[k].opt, v[i].path,
				    v[k].out ? "first output" : "input");
		}
	}
	/*
	 * One overwrite rule for every file we write: job outputs are checked
	 * in job_run() (it knows about --resume); the others here, before any
	 * work, and after the collision check, whose message is the clearer.
	 */
	for (int i = 0; i < n; i++)
		if (v[i].out && !o->force && v[i].exists && S_ISREG(v[i].st.st_mode) &&
		    v[i].st.st_size > 0 &&
		    (!strcmp(v[i].opt, "--report") || !strcmp(v[i].opt, "--trace") ||
		     (!job && !strcmp(v[i].opt, "--output"))))
			die("%s %s exists and is not empty; use --force to overwrite it",
			    v[i].opt, v[i].path);
	for (int i = 0; i < n; i++)
		free(v[i].canon);
	free(v);
	free(lost);
	free(ckpt);
	free(nscache);
}

static unsigned stats_given;	/* a non-zero --stats value */

/* Was option @val given on the command line? */
static bool given(const unsigned char *seen, int val)
{
	for (size_t i = 0; i < ARRAY_SIZE(opt_table); i++)
		if (opt_table[i].o.val == val)
			return seen[i];
	return false;
}

/*
 * check_args() - arguments that are fine one by one but not together, and
 * positional arguments a command would otherwise drop without a word.
 */
static void check_args(struct opts *o, unsigned cid, const unsigned char *seen)
{
	static const int cidr_ops[] = { O_AGG, O_COUNT, O_EXPAND, O_SHUFFLE, O_SPLIT };
	int nops = 0;

	switch (cid) {
	case C_RESOLVE:
		/* massdns style: the names file may also be the argument */
		if (o->ninputs > 1)
			die("resolve takes one names file, got %d arguments", o->ninputs);
		if (o->ninputs == 1) {
			if (o->list)
				die("give the names file either with -l or as the argument, not both");
			o->list = o->inputs[0];
		}
		break;
	case C_RESOLVERS:
		if (o->ninputs > 1)
			die("resolvers takes one LIST or FILE (join addresses with commas), "
			    "got %d arguments", o->ninputs);
		if (o->ninputs == 1 && o->list)
			die("give the resolvers either with -l or as the argument, not both");
		break;
	case C_BENCH:
		if (o->ninputs > 1 || (o->ninputs == 1 && strcmp(o->inputs[0], "pipeline")))
			die("bench takes no argument or 'pipeline', got '%s'", o->inputs[0]);
		break;
	case C_BRUTE:
	case C_GEN:
	case C_CPU:
		if (o->ninputs)
			die("%s takes no arguments, got '%s'", o->cmd, o->inputs[0]);
		break;
	}
	for (size_t i = 0; i < ARRAY_SIZE(cidr_ops); i++)
		nops += given(seen, cidr_ops[i]);
	if (nops > 1)
		die("--aggregate, --count, --expand, --shuffle and --split exclude each other");
	if (given(seen, O_NOLOST) && given(seen, O_LOST))
		die("--no-lost and --lost exclude each other");
	if (o->json && (o->names_only || o->resp_only))
		die("--json excludes --%s", o->names_only ? "names-only" : "resp-only");
	if (o->all && o->nrcodes)
		die("--rcode already chooses what is printed; drop --all");
	if (given(seen, 'q') && given(seen, 'v'))
		die("-q and -v exclude each other");
	if (given(seen, 'q') && stats_given)
		die("-q turns progress off; drop it or --stats");
	if (o->resp_only && (o->all || o->nrcodes))
		die("--resp-only prints record data only; it has nothing to show for "
		    "--all or --rcode statuses");
	if (cid == C_PTR && o->names_only && o->nrcodes)
		die("ptr --names-only prints PTR names; use the default output with --rcode");
	if (o->force && !o->out && !o->report && !o->trace_path)
		die("--force needs -o, --report or --trace (it allows overwriting them)");
	if (given(seen, O_PFACTOR) && (o->passes ? o->passes : cid == C_PTR ? 3 : 1) < 2)
		die("--pass-factor needs --passes 2 or more");
	if (cid == C_RESOLVE && given(seen, O_WPROBES) && !o->wild_zones)
		die("--wildcard-probes needs --wildcard-zones for resolve");
	if (cid == C_BENCH && !(o->ninputs == 1) && (given(seen, 'e') || o->json))
		die("bench: -e and -j apply to 'bench pipeline' only");
	if (o->seed_set && cid == C_PTR && o->no_shuffle)
		die("--seed has no effect with --no-shuffle");
	if (o->seed_set && cid == C_CIDR && o->cidr_op != CIDR_SHUFFLE)
		die("--seed needs --shuffle");
	if (o->no_auth && (given(seen, O_APORT) || given(seen, O_ARATE) ||
			   given(seen, O_NOTCPPIPE)))
		die("--no-auth asks no authoritative server: drop "
		    "--auth-port/--auth-rate/--no-tcp-pipeline");
	if (o->no_auth && (o->no_nx_cut || given(seen, O_NXAUDIT)))
		die("--no-auth skips the NS discovery that finds NXDOMAIN /24s: "
		    "drop --no-nx-cut/--nx-audit");
	if (o->no_nx_cut && given(seen, O_NXAUDIT))
		die("--nx-audit checks the NXDOMAIN cut, which --no-nx-cut turns off");
	if (o->no_auth && (o->no_lame_cut || given(seen, O_LAMEAUDIT)))
		die("--no-auth skips the NS discovery that finds lame /24s: "
		    "drop --no-lame-cut/--lame-audit");
	if (o->no_lame_cut && given(seen, O_LAMEAUDIT))
		die("--lame-audit checks the lame cut, which --no-lame-cut turns off");
	if (o->no_wildcard && (given(seen, O_WZONES) || given(seen, O_WPROBES)))
		die("--no-wildcard excludes --wildcard-zones and --wildcard-probes");
	if (given(seen, O_TREVENTS) && !o->trace_path && !o->profile)
		die("--trace-events needs --trace or --profile");
	if (given(seen, O_EVSAMPLE) && !o->events)
		die("--events-sample needs --events");
	if (given(seen, 's') && !given(seen, 'e') && cid == C_GEN)
		die("gen needs -e END with -s START");
	/*
	 * --timeout outside the RTO clamp: move a default bound to it, but
	 * two explicit values that disagree are an error.
	 */
	if (given(seen, O_TIMEOUT)) {
		if (o->ec.timeout_ms < o->ec.min_rto_ms) {
			if (given(seen, O_MINTO))
				die("--timeout %u is below --min-timeout %u",
				    o->ec.timeout_ms, o->ec.min_rto_ms);
			o->ec.min_rto_ms = o->ec.timeout_ms;
		}
		if (o->ec.timeout_ms > o->ec.max_rto_ms) {
			if (given(seen, O_MAXTO))
				die("--timeout %u is above --max-timeout %u",
				    o->ec.timeout_ms, o->ec.max_rto_ms);
			o->ec.max_rto_ms = o->ec.timeout_ms;
		}
	}
}

int main(int argc, char **argv)
{
	struct option lopts[ARRAY_SIZE(opt_table) + 1];
	char sopts[128];
	size_t sl = 0;
	struct opts o;
	unsigned char seen[ARRAY_SIZE(opt_table)] = { 0 };
	unsigned cid = 0;
	int (*fn)(struct opts *) = NULL;
	int c, rc;

	defaults(&o);
	if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help") ||
	    !strcmp(argv[1], "help")) {
		bool known = argc < 3;

		for (size_t i = 0; argc == 3 && i < ARRAY_SIZE(commands); i++)
			known |= !strcmp(argv[2], commands[i].name);
		if (argc > 3 || !known) {
			fprintf(stderr, "dnsfast: help takes one command name\n\n");
			usage(stderr, NULL);
			return 1;
		}
		usage(stdout, argc > 2 ? argv[2] : NULL);
		return argc < 2 ? 1 : 0;
	}
	if (!strcmp(argv[1], "--version") || !strcmp(argv[1], "version")) {
		if (argc > 2) {
			fprintf(stderr, "dnsfast: version takes no arguments\n");
			return 1;
		}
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
			if (opt_table[i].o.val != c)
				continue;
			name = opt_table[i].o.name;
			if (!(opt_table[i].cmds & cid))
				die("--%s does not apply to '%s'", name, o.cmd);
			/*
			 * A value given twice is a mistake (which one did the
			 * user mean?), except for the lists that add up.
			 */
			if (opt_table[i].o.has_arg) {
				if (!*optarg)
					die("--%s: empty value", name);
				/* "-o --force" makes a file named --force */
				if (!strncmp(optarg, "--", 2) && c == 'f')
					die("--%s: '%s' looks like an option, not a pattern",
					    name, optarg);
				if (!strncmp(optarg, "--", 2) && c < 256 && strchr("olwdixr", c))
					die("--%s: '%s' looks like an option; write ./%s for a "
					    "file of that name", name, optarg, optarg);
				if (!strncmp(optarg, "--", 2) &&
				    (c == O_LOST || c == O_REPORT || c == O_TRACE ||
				     c == O_WZONES || c == O_BASELINE))
					die("--%s: '%s' looks like an option; write ./%s for a "
					    "file of that name", name, optarg, optarg);
				bool adds_up = c == 'i' || c == 'x' || c == 'd' ||
					       c == O_RCODE;

				if (seen[i] && !adds_up)
					die("--%s is given twice", name);
			}
			seen[i]++;
		}
		switch (c) {
		case 'h': usage(stdout, o.cmd); return 0;
		case 'r': o.resolvers = optarg; break;
		case O_RRATE: o.resolver_rate = rate_arg(name, optarg, 1e7); break;
		case O_ARATE: o.auth_rate = rate_arg(name, optarg, 1e7); break;
		case O_PORT: o.port = (uint16_t)num(name, optarg, 1, 65535); break;
		case O_APORT: o.auth_port = (uint16_t)num(name, optarg, 1, 65535); break;
		case 't': o.ec.threads = (int)num(name, optarg, 1, 16); break;
		case O_WINDOW: o.ec.window = (int)num(name, optarg, 1, 16384); break;
		case O_TCPT: o.ec.tcp_threads = (int)num(name, optarg, 1, 64); break;
		case O_RETRIES: o.ec.retries = (int)num(name, optarg, 0, 50); break;
		case O_SFRETRIES: o.ec.servfail_retries = (int)num(name, optarg, 0, 20); break;
		case O_TIMEOUT: o.ec.timeout_ms = (uint32_t)num(name, optarg, 10, 8000); break;
		case O_MINTO: o.ec.min_rto_ms = (uint32_t)num(name, optarg, 10, 8000); break;
		case O_MAXTO: o.ec.max_rto_ms = (uint32_t)num(name, optarg, 10, 8000); break;
		case O_RATE: o.ec.rate = rate_arg(name, optarg, 1e8); break;
		case O_NOEDNS: o.ec.edns = false; break;
		case O_RCVBUF: o.ec.rcvbuf = buf_arg(name, optarg); break;
		case O_SNDBUF: o.ec.sndbuf = buf_arg(name, optarg); break;
		case O_STATS: o.ec.stats_sec = (unsigned)num(name, optarg, 0, 86400);
			stats_given = o.ec.stats_sec; break;
		case 'o': o.out = optarg; break;
		case O_LOST: o.lost = optarg; break;
		case O_NOLOST: o.no_lost = true; break;
		case 'j': o.json = true; break;
		case O_RESPONLY: o.resp_only = true; break;
		case O_NAMESONLY: o.names_only = true; break;
		case O_NORD: o.ec.no_rd = true; break;
		case O_RCODE: split_list(name, optarg, rcode_item, &o); break;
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
		case O_NONXCUT: o.no_nx_cut = true; break;
		case O_NXAUDIT: o.nx_audit = (uint32_t)num(name, optarg, 0, 1u << 20); break;
		case O_NOLAMECUT: o.no_lame_cut = true; break;
		case O_NOTCPPIPE: o.ec.no_tcp_pipeline = true; break;
		case O_LAMEAUDIT: o.lame_audit = (uint32_t)num(name, optarg, 0, 1u << 20); break;
		case O_NOSHUF: o.no_shuffle = true; break;
		case O_MATCH: o.match = optarg; break;
		case O_NOWILD: o.no_wildcard = true; break;
		case O_WPROBES: o.wild_probes = (int)num(name, optarg, 1, 64); break;
		case O_WZONES: o.wild_zones = optarg; break;
		case O_SOURCES: split_list(name, optarg, source_item, NULL);
			o.sources = optarg; break;
		case O_MERGE:
			if (strcmp(optarg, "first") && strcmp(optarg, "union"))
				bad_arg(name, optarg, "'first' or 'union'");
			o.merge = optarg; break;
		case O_AGG: o.aggregate = true; o.cidr_op = CIDR_AGGREGATE; break;
		case O_NETTO: o.net_timeout = (int)num(name, optarg, 100, 600000); break;
		case O_COUNT: o.cidr_op = CIDR_COUNT; break;
		case O_EXPAND: o.cidr_op = CIDR_EXPAND; break;
		case O_SHUFFLE: o.cidr_op = CIDR_SHUFFLE; break;
		case O_SPLIT: o.cidr_op = CIDR_SPLIT;
			o.split = (int)num(name, optarg, 0, 32); break;
		case O_NXZONE: {
			struct name_list l = { name, 0, 2 };	/* NX_PROBES */

			split_list(name, optarg, name_item, &l);
			o.nx_zone = optarg;
			break;
		}
		case O_BASELINE: o.baseline = optarg; break;
		case O_CHECK: {
			struct name_list l = { name, 0, 8 };	/* MAX_CHECKS */

			split_list(name, optarg, name_item, &l);
			o.checks = optarg;
			break;
		}
		case O_REPORT: o.report = optarg; break;
		case O_TRACE: o.trace_path = optarg; break;
		case O_STATSFILE: o.ec.stats_file = optarg; break;
		case O_EVENTS: o.events = optarg; break;
		case O_CKPTWIN: {
			uint64_t v = num(name, optarg, 1u << 16, 1u << 26), p = 1;

			while (p < v)
				p <<= 1;
			o.ckpt_window = (uint32_t)p;
			break;
		}
		case O_EVSAMPLE: o.events_sample = (uint32_t)num(name, optarg, 1, UINT32_MAX); break;
		case O_PROFILE: o.profile = true; break;
		case O_TREVENTS: o.trace_events = num(name, optarg, 1024, 1ULL << 28); break;
		default: die("internal: option %d", c);
		}
	}
	for (int i = optind; i < argc; i++) {
		if (!*argv[i])
			die("empty argument (an unquoted empty variable?)");
		push(&o.inputs, &o.ninputs, argv[i]);
	}
	if (arch_init(o.simd))
		die("--simd %s: unknown tier or not supported by this CPU/OS "
		    "(see dnsfast cpu)", o.simd);
	dns_init();
	if (given(seen, O_CHECK))
		split_list("check", o.checks, name_check, "check");
	if (given(seen, O_NXZONE))
		split_list("nx-zone", o.nx_zone, name_check, "nx-zone");
	check_args(&o, cid, seen);
	check_paths(&o, cid);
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
	install_signals();
#ifdef DNSFAST_TRACE
	if (o.trace_path) {
		/* find an unwritable path now, not after the whole run */
		FILE *tf = fopen(o.trace_path, "w");

		if (!tf)
			die("--trace %s: %s", o.trace_path, strerror(errno));
		fclose(tf);
	}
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

	if (o.events && evlog_open(o.events, o.events_sample))
		die("--events %s: %s", o.events, strerror(errno));
	rc = fn(&o);
	evlog_close();
	if (__atomic_load_n(&g_epipe, __ATOMIC_RELAXED))
		rc = 141;
	else if (rc == 1 && g_signaled)
		rc = 130;	/* Ctrl-C while reading input (cidr, -i, -l ...) */
#ifdef DNSFAST_TRACE
	if (o.profile)
		trace_profile(stderr);
	if (o.trace_path && trace_dump(o.trace_path) && !rc)
		rc = 1;
#endif
	opts_free(&o);
	free(domain_files);
	return rc;
}
