// SPDX-License-Identifier: MIT
/*
 * net.c - server table, resolver lists, limiter and RTT bookkeeping.
 */
#include "net.h"
#include "dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

struct srvtab g_srv;

/* Same twelve resolvers the AS63949 sweep used (resolvers-used.txt). */
static const char *const public_resolvers[] = {
	"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "94.140.14.14",
	"94.140.15.15", "64.6.64.6", "64.6.65.6", "156.154.70.1",
	"156.154.71.1", "208.67.222.222", "208.67.220.220",
};

/**
 * gcra_set_rate() - change a limiter's rate.
 * @g:   limiter
 * @qps: packets per second; <= 0 or infinite disables the limiter
 *
 * The burst is 10 ms worth of packets (at least 1, at most 256): enough to
 * fill one sendmmsg() batch without letting a resolver see a spike.
 */
void gcra_set_rate(struct gcra *g, double qps)
{
	uint64_t iv, burst;

	if (!(qps > 0) || isinf(qps)) {
		WRITE_ONCE(g->interval, 0);
		return;
	}
	iv = (uint64_t)(1e9 / qps);
	if (!iv)
		iv = 1;
	burst = (uint64_t)(qps / 100.0);
	burst = MAX(burst, 1);
	burst = MIN(burst, 256);
	WRITE_ONCE(g->tau, iv * burst);
	WRITE_ONCE(g->interval, iv);
}

/**
 * parse_endpoint() - "a.b.c.d" or "a.b.c.d:port".
 * @text:    input
 * @len:     its length
 * @defport: port when none is given
 * @sa:      out
 *
 * Return: 0 or -1.
 */
int parse_endpoint(const char *text, size_t len, uint16_t defport,
		   struct sockaddr_in *sa)
{
	const char *colon = memchr(text, ':', len);
	size_t iplen = colon ? (size_t)(colon - text) : len;
	unsigned long port = defport;
	uint32_t ip;

	if (ip4_parse(text, iplen, &ip))
		return -1;
	if (colon) {
		char buf[8];
		size_t pl = len - iplen - 1;
		char *end;

		if (pl == 0 || pl >= sizeof(buf))
			return -1;
		memcpy(buf, colon + 1, pl);
		buf[pl] = 0;
		/* digits only: strtoul() would also take " 53", "+53", "-0" */
		for (size_t i = 0; i < pl; i++)
			if (buf[i] < '0' || buf[i] > '9')
				return -1;
		port = strtoul(buf, &end, 10);
		if (*end || port == 0 || port > 65535)
			return -1;
	}
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons((uint16_t)port);
	sa->sin_addr.s_addr = htonl(ip);
	return 0;
}

/*
 * Address index of g_srv.s: open addressing, slot = server index + 1.
 * A /0 PTR sweep registers ~90k authoritative addresses, one lookup per
 * NS address of each of ~4.4M zones; the linear scan this replaces made
 * building the server sets take 17 minutes.
 */
static uint32_t *srv_ht;
static size_t srv_hmask;

static size_t srv_hash(uint32_t addr, uint16_t port, int kind)
{
	uint64_t k = ((uint64_t)addr << 24) ^ ((uint64_t)port << 8) ^ (uint64_t)kind;

	k *= 0x9e3779b97f4a7c15ull;
	return (size_t)(k >> 32);
}

static void srv_ht_put(uint32_t i)
{
	const struct server *sv = &g_srv.s[i];
	size_t h = srv_hash(sv->sa.sin_addr.s_addr, sv->sa.sin_port, sv->kind);

	while (srv_ht[h & srv_hmask])
		h++;
	srv_ht[h & srv_hmask] = i + 1;
}

static void srv_ht_grow(void)
{
	size_t cap = 64;

	while (cap < (size_t)g_srv.n * 2 + 2)
		cap <<= 1;
	free(srv_ht);
	srv_ht = xcalloc(cap, sizeof(*srv_ht));
	srv_hmask = cap - 1;
	for (uint32_t i = 0; i < g_srv.n; i++)
		srv_ht_put(i);
}

/**
 * srv_find() - index of the server with this address and kind.
 * @sa:   address
 * @kind: enum srv_kind
 *
 * Return: server index, or -1.
 */
int srv_find(const struct sockaddr_in *sa, int kind)
{
	if (!srv_ht || (size_t)g_srv.n * 2 + 2 > srv_hmask + 1)
		srv_ht_grow();
	for (size_t h = srv_hash(sa->sin_addr.s_addr, sa->sin_port, kind);
	     srv_ht[h & srv_hmask]; h++) {
		uint32_t i = srv_ht[h & srv_hmask] - 1;
		const struct server *s = &g_srv.s[i];

		if (s->kind == kind && s->sa.sin_addr.s_addr == sa->sin_addr.s_addr &&
		    s->sa.sin_port == sa->sin_port)
			return (int)i;
	}
	return -1;
}

/**
 * srv_add() - add a server, or return the existing one with that address.
 * @sa:       address
 * @kind:     enum srv_kind
 * @rate_max: per-server ceiling in q/s (0 = unlimited)
 *
 * Must not be called while an engine run is active: the table may move.
 *
 * Return: server index.
 */
uint32_t srv_add(const struct sockaddr_in *sa, int kind, double rate_max)
{
	struct server *s;
	int found = srv_find(sa, kind);

	if (found >= 0)
		return (uint32_t)found;
	if (g_srv.n == g_srv.cap) {
		uint32_t ncap = g_srv.cap ? g_srv.cap * 2 : 64;
		struct server *ns = xaligned_alloc(CACHELINE, ncap * sizeof(*ns));

		if (g_srv.n)
			memcpy(ns, g_srv.s, g_srv.n * sizeof(*ns));
		free(g_srv.s);
		g_srv.s = ns;
		g_srv.cap = ncap;
	}
	s = &g_srv.s[g_srv.n];
	memset(s, 0, sizeof(*s));
	s->sa = *sa;
	s->kind = (uint8_t)kind;
	snprintf(s->label, sizeof(s->label), "%s:%u", inet_ntoa(sa->sin_addr),
		 ntohs(sa->sin_port));
	s->rate_max = rate_max > 0 ? rate_max : INFINITY;
	s->rate = s->rate_max;
	s->rate_min = isinf(s->rate_max) ? 50.0 : MIN(50.0, s->rate_max);
	s->sick_ms = 1000;
	s->health = 65535;	/* until measured: as good as any */
	gcra_set_rate(&s->lim, s->rate);
	g_srv.n++;
	if ((size_t)g_srv.n * 2 + 2 > srv_hmask + 1)
		srv_ht_grow();		/* includes the new server */
	else
		srv_ht_put(g_srv.n - 1);
	return g_srv.n - 1;
}

/**
 * srvset_add() - register a server set.
 * @idx: server indices (copied)
 * @n:   count, at least 1
 *
 * Return: set id.
 */
uint32_t srvset_add(const uint32_t *idx, uint32_t n)
{
	struct srvset *set;

	if (g_srv.nsets == g_srv.setcap) {
		g_srv.setcap = g_srv.setcap ? g_srv.setcap * 2 : 16;
		g_srv.sets = xrealloc(g_srv.sets, g_srv.setcap * sizeof(*g_srv.sets));
	}
	set = &g_srv.sets[g_srv.nsets];
	set->n = n;
	set->idx = xmalloc(n * sizeof(*idx));
	memcpy(set->idx, idx, n * sizeof(*idx));
	return g_srv.nsets++;
}

static char *trim(char *s)
{
	char *e;

	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
		s++;
	e = s + strlen(s);
	while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' ||
			 e[-1] == '\n'))
		*--e = 0;
	return s;
}

/**
 * srv_addr_unusable() - why @ip (host order) cannot be a DNS server.
 *
 * Return: NULL when the address is usable, else a short reason.
 * Loopback stays allowed (local resolvers, the test mock).
 */
const char *srv_addr_unusable(uint32_t ip)
{
	if ((ip >> 24) == 0)
		return "0.0.0.0/8 is not a destination address";
	if (ip == 0xffffffffu)
		return "the broadcast address is not a DNS server";
	if ((ip >> 28) == 0xe)
		return "multicast address (224.0.0.0/4)";
	if ((ip >> 28) == 0xf)
		return "reserved address (240.0.0.0/4)";
	return NULL;
}

enum { RES_OK, RES_BAD, RES_UNUSABLE, RES_DUP };

static int add_resolver_text(const char *t, uint16_t port, double rate,
			     uint32_t **idx, uint32_t *n, uint32_t *cap,
			     const char **why)
{
	struct sockaddr_in sa;
	uint32_t id;
	int found;

	*why = NULL;
	if (parse_endpoint(t, strlen(t), port, &sa))
		return RES_BAD;
	*why = srv_addr_unusable(ntohl(sa.sin_addr.s_addr));
	if (*why)
		return RES_UNUSABLE;
	/*
	 * The same address twice would share one server entry, and so one
	 * limiter and one RTT estimate: listing it twice gives it no extra
	 * rate, it only doubles its share of the rotation. Refuse that.
	 */
	found = srv_find(&sa, SRV_RECURSIVE);
	if (found >= 0)
		for (uint32_t i = 0; i < *n; i++)
			if ((*idx)[i] == (uint32_t)found)
				return RES_DUP;
	if (*n == *cap) {
		*cap = *cap ? *cap * 2 : 16;
		*idx = xrealloc(*idx, *cap * sizeof(**idx));
	}
	id = srv_add(&sa, SRV_RECURSIVE, rate);
	(*idx)[(*n)++] = id;
	return RES_OK;
}

/**
 * srv_load_resolvers() - build a recursive server set.
 * @spec:     "public" (built-in list), a file (one ip[:port] per line, '#'
 *            comments), or a comma separated list
 * @port:     default port
 * @rate_max: per-resolver ceiling in q/s (0 = unlimited)
 * @set_out:  out: set id
 *
 * Items of a comma separated list are trimmed of blanks; an empty item, a
 * malformed or unusable address and an address given twice are errors. In
 * a file blank lines and comments are normal; bad lines are skipped with a
 * warning, and repeated addresses are used once (also with a warning).
 *
 * Return: number of resolvers, or -1 (errors are logged).
 */
int srv_load_resolvers(const char *spec, uint16_t port, double rate_max,
		       uint32_t *set_out)
{
	uint32_t *idx = NULL, n = 0, cap = 0;
	struct stat st;
	const char *why;
	int bad = 0;

	if (!spec || strcmp(spec, "public") == 0) {
		spec = "public";
		for (size_t i = 0; i < ARRAY_SIZE(public_resolvers); i++)
			add_resolver_text(public_resolvers[i], port, rate_max,
					  &idx, &n, &cap, &why);
	} else if (stat(spec, &st) == 0 && S_ISREG(st.st_mode)) {
		FILE *f = fopen(spec, "r");
		char line[256];
		unsigned ln = 0, dups = 0;

		if (!f) {
			pr_err("resolvers: %s: %s", spec, strerror(errno));
			return -1;
		}
		while (fgets(line, sizeof(line), f)) {
			char *t, *hash = strchr(line, '#');
			int r;

			ln++;
			if (hash)
				*hash = 0;
			t = trim(line);
			if (!*t)
				continue;
			r = add_resolver_text(t, port, rate_max, &idx, &n, &cap, &why);
			if (r == RES_DUP) {
				dups++;
			} else if (r != RES_OK) {
				if (bad++ < 5)
					pr_warn("resolvers: %s:%u: %s '%s'%s%s",
						spec, ln, r == RES_BAD ? "bad entry"
						: "unusable address", t,
						why ? ": " : "", why ? why : "");
			}
		}
		fclose(f);
		if (dups)
			pr_warn("resolvers: %s: %u repeated addresses used once",
				spec, dups);
	} else {
		const char *p = spec;

		for (;;) {
			const char *comma = strchr(p, ',');
			size_t len = comma ? (size_t)(comma - p) : strlen(p);
			char *item = xmalloc(len + 1), *t;
			int r;

			memcpy(item, p, len);
			item[len] = 0;
			t = trim(item);
			if (!*t) {
				pr_err("resolvers: empty item in '%s'", spec);
				r = RES_BAD;
			} else {
				r = add_resolver_text(t, port, rate_max, &idx, &n,
						      &cap, &why);
				if (r == RES_BAD)
					pr_err("resolvers: bad entry '%s' (IPv4[:port], "
					       "a file, or \"public\")", t);
				else if (r == RES_UNUSABLE)
					pr_err("resolvers: '%s' is not usable: %s", t, why);
				else if (r == RES_DUP)
					pr_err("resolvers: '%s' is listed twice", t);
			}
			free(item);
			if (r != RES_OK)
				bad++;
			if (!comma)
				break;
			p = comma + 1;
		}
		if (bad) {
			free(idx);
			return -1;
		}
	}
	if (!n) {
		pr_err("resolvers: no usable resolver in '%s'", spec);
		free(idx);
		return -1;
	}
	*set_out = srvset_add(idx, n);
	free(idx);
	return (int)n;
}

/**
 * srv_scale_rates() - multiply every finite ceiling and current rate.
 * @factor: e.g. 0.5 for a gentler second pass
 */
void srv_scale_rates(double factor)
{
	for (uint32_t i = 0; i < g_srv.n; i++) {
		struct server *s = &g_srv.s[i];

		if (!isinf(s->rate_max))
			s->rate_max = MAX(s->rate_max * factor, s->rate_min);
		if (!isinf(s->rate))
			s->rate = MAX(MIN(s->rate * factor, s->rate_max), s->rate_min);
		gcra_set_rate(&s->lim, s->rate);
	}
}

/**
 * srv_rtt_sample() - feed one RTT measurement (RFC 6298 2.2/2.3).
 * @s:      server
 * @rtt_ns: measured round trip
 *
 * Racy by design: two workers may update at once and one sample is lost,
 * which an EWMA does not care about. Each field is written atomically.
 */
void srv_rtt_sample(struct server *s, uint64_t rtt_ns)
{
	uint32_t r = (uint32_t)MIN(rtt_ns / NSEC_PER_USEC, 60000000ULL);
	uint32_t srtt = READ_ONCE(s->srtt_us), var = READ_ONCE(s->rttvar_us);

	if (!r)
		r = 1;
	if (!srtt) {
		srtt = r;
		var = r / 2;
	} else {
		uint32_t d = srtt > r ? srtt - r : r - srtt;

		var = (uint32_t)(((uint64_t)var * 3 + d) / 4);
		srtt = (uint32_t)(((uint64_t)srtt * 7 + r) / 8);
		if (!srtt)
			srtt = 1;
	}
	WRITE_ONCE(s->rttvar_us, var);
	WRITE_ONCE(s->srtt_us, srtt);
	{
		uint32_t mx = READ_ONCE(s->rttmax_us);

		mx = r >= mx ? r : mx - (mx - r) / 64;
		WRITE_ONCE(s->rttmax_us, mx);
	}
}

int set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL);

	return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/**
 * udp_socket() - non-blocking UDP socket on a random local port.
 * @rcvbuf: SO_RCVBUF wish (bytes, 0 = kernel default)
 * @sndbuf: SO_SNDBUF wish
 *
 * Large buffers matter: with the default ~200 KiB a burst of replies is
 * dropped by the kernel before recvmmsg() runs (the massdns C4 result).
 * The kernel caps the value at net.core.rmem_max; the effective size is
 * logged at debug level.
 *
 * Return: fd or -1.
 */
int udp_socket(int rcvbuf, int sndbuf)
{
	struct sockaddr_in any = { .sin_family = AF_INET };
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	socklen_t sl = sizeof(int);
	int v;

	if (fd < 0)
		return -1;
	if (rcvbuf > 0)
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
	if (sndbuf > 0)
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
	if (bind(fd, (struct sockaddr *)&any, sizeof(any))) {
		close(fd);
		return -1;
	}
	if (g_log_level >= LOG_DEBUG &&
	    getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, &sl) == 0)
		pr_debug("udp socket fd %d: rcvbuf %d bytes", fd, v);
	return fd;
}
