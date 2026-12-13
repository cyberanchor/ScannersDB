/* SPDX-License-Identifier: MIT */
/*
 * net.h - the server table (resolvers and authoritative servers), rate
 *         limiting (GCRA), retransmission timeout estimation and sockets.
 *
 * Servers are shared by all workers. Everything a worker touches on the hot
 * path is either written with a single CAS (the GCRA arrival time) or is a
 * statistic where a lost update is harmless (the RTT estimate). Counters
 * are per worker (see engine.c), so no cache line bounces between workers
 * for accounting.
 */
#ifndef DNSFAST_NET_H
#define DNSFAST_NET_H

#include "compat.h"

#include <netinet/in.h>

/**
 * struct gcra - Generic Cell Rate Algorithm limiter (ATM / RFC 2697 style).
 * @tat:      theoretical arrival time of the next cell, ns
 * @interval: ns between cells; 0 = unlimited
 * @tau:      burst tolerance, ns (interval * burst)
 *
 * gcra_take() is wait-free for the caller that wins the CAS and lock-free
 * overall. The controller may change @interval/@tau at any time.
 */
struct gcra {
	uint64_t tat;
	uint64_t interval;
	uint64_t tau;
};

/**
 * gcra_take() - take one token.
 * @g:   limiter
 * @now: now_ns()
 *
 * Return: 0 if the packet may be sent, else nanoseconds until it may.
 */
static inline uint64_t gcra_take(struct gcra *g, uint64_t now)
{
	uint64_t iv = READ_ONCE(g->interval), tau, tat;

	if (!iv)
		return 0;
	tau = READ_ONCE(g->tau);
	tat = __atomic_load_n(&g->tat, __ATOMIC_RELAXED);
	for (;;) {
		uint64_t t = tat > now ? tat : now;

		if (t - now > tau)
			return t - now - tau;
		if (__atomic_compare_exchange_n(&g->tat, &tat, t + iv, true,
						__ATOMIC_RELAXED,
						__ATOMIC_RELAXED))
			return 0;
	}
}

/** gcra_peek() - like gcra_take(), but only look: 0 if a token is there now. */
static inline uint64_t gcra_peek(struct gcra *g, uint64_t now)
{
	uint64_t iv = READ_ONCE(g->interval), tau, tat, t;

	if (!iv)
		return 0;
	tau = READ_ONCE(g->tau);
	tat = __atomic_load_n(&g->tat, __ATOMIC_RELAXED);
	t = tat > now ? tat : now;
	return t - now > tau ? t - now - tau : 0;
}

/** gcra_untake() - give back a token taken by gcra_take() but not used. */
static inline void gcra_untake(struct gcra *g)
{
	uint64_t iv = READ_ONCE(g->interval);
	uint64_t tat = __atomic_load_n(&g->tat, __ATOMIC_RELAXED);

	while (iv && tat >= iv &&
	       !__atomic_compare_exchange_n(&g->tat, &tat, tat - iv, true,
					    __ATOMIC_RELAXED, __ATOMIC_RELAXED))
		;
}

void gcra_set_rate(struct gcra *g, double qps);

enum srv_kind { SRV_RECURSIVE = 0, SRV_AUTH = 1 };

/**
 * struct server - one DNS server.
 * @sa:        address
 * @label:     "a.b.c.d:port" for logs and output
 * @kind:      enum srv_kind (RD bit, fallback rules)
 * @lim:       per-server limiter (hot, own cache line)
 * @srtt_us:   smoothed RTT (RFC 6298), 0 = no sample yet
 * @rttvar_us: RTT variance
 * @rttmax_us: recent maximum RTT (jumps up at once, decays by 1/64 per sample)
 * @sick_until: now_ns() before which the server is avoided
 * @health:    share of recent attempts that got a reply, 0..65535 (written
 *             by the controller; pick_server() prefers the healthy ones)
 * @tcp_mode:  it limits UDP answers (RRL slips): ask over pipelined TCP
 * @tcp_qmax:  queries it answers per TCP connection before closing it, as
 *             learned from a close or reset by the server with queries in
 *             flight; it grows again, see tcp_qmax_ok() (0: no limit)
 * @tcp_qok:   connections that carried @tcp_qmax queries and got every
 *             answer since the server last ended one early
 * @tcp_fails: TCP connections to it in a row that broke before answering
 * @tcp_off_ms/@tcp_off_until: TCP back-off, UDP only until then
 * @nosoa_tcp/@nosoa_empty: empty SOA-less replies re-asked over TCP, and
 *             how many came back empty again (written by the TCP threads)
 * @nosoa_off: this server sends NODATA without SOA by design: stop re-asking
 *
 * The rest is private to the controller thread.
 */
struct server {
	struct sockaddr_in sa;
	char label[24];
	uint8_t kind;
	uint8_t nosoa_off;
	uint32_t nosoa_tcp, nosoa_empty;

	struct gcra lim __cacheline_aligned;
	uint32_t srtt_us;
	uint32_t rttvar_us;
	uint32_t rttmax_us;
	uint64_t sick_until;
	uint16_t health;
	uint8_t tcp_mode;
	uint32_t tcp_qmax;
	uint32_t tcp_qok;
	uint32_t tcp_fails;
	uint32_t tcp_off_ms;
	uint64_t tcp_off_until;

	/* controller-private */
	double rate, rate_max, rate_min;
	uint64_t c_sent, c_ans, c_to, c_slip;		/* fast window (sickness, health) */
	uint64_t a_sent, a_to, a_ans, a_slip, a_ns;	/* slow window (rate control) */
	uint64_t f_sent, f_ans, f_to, f_slip;		/* at the last --stats-file snapshot */
	double base_loss, prev_loss, prev_rate, prev_send, prev_ans;
	int last_dir;
	uint32_t sick_ms;
	uint32_t sick_events;
} __cacheline_aligned;

/**
 * struct srvset - an ordered set of server indices tasks may use.
 *
 * Set 0 is always the recursive resolvers. Authoritative mode creates one
 * set per distinct NS address list; resolver validation creates one set
 * per resolver.
 */
struct srvset {
	uint32_t n;
	uint32_t *idx;
};

struct srvtab {
	struct server *s;
	uint32_t n, cap;
	struct srvset *sets;
	uint32_t nsets, setcap;
};

extern struct srvtab g_srv;

uint32_t srv_add(const struct sockaddr_in *sa, int kind, double rate_max);
uint32_t srvset_add(const uint32_t *idx, uint32_t n);
int srv_find(const struct sockaddr_in *sa, int kind);
int srv_load_resolvers(const char *spec, uint16_t port, double rate_max,
		       uint32_t *set_out);
void srv_scale_rates(double factor);

int parse_endpoint(const char *text, size_t len, uint16_t defport,
		   struct sockaddr_in *sa);
const char *srv_addr_unusable(uint32_t ip);

/**
 * srv_rto_ns() - retransmission timeout for @s (RFC 6298 section 2).
 * @s:      server
 * @def_ms: initial timeout before the first RTT sample
 * @min_ms: lower clamp
 * @max_ms: upper clamp
 */
static inline uint64_t srv_rto_ns(const struct server *s, uint32_t def_ms,
				  uint32_t min_ms, uint32_t max_ms)
{
	uint32_t srtt = READ_ONCE(s->srtt_us), var = READ_ONCE(s->rttvar_us);
	uint64_t rto_us = srtt ? (uint64_t)srtt + MAX(4ULL * var, 10000ULL)
			       : (uint64_t)def_ms * 1000;

	/*
	 * Queueing guard: a burst of queries to a busy server is answered over
	 * a growing delay. The first (fast) answers pull SRTT down long before
	 * the tail of the queue arrives, and plain RFC 6298 then retransmits
	 * the whole tail for nothing. Never time out faster than 1.25x the
	 * worst recent RTT.
	 */
	if (srtt)
		rto_us = MAX(rto_us, (uint64_t)READ_ONCE(s->rttmax_us) * 5 / 4);

	rto_us = MAX(rto_us, (uint64_t)min_ms * 1000);
	rto_us = MIN(rto_us, (uint64_t)max_ms * 1000);
	return rto_us * NSEC_PER_USEC;
}

void srv_rtt_sample(struct server *s, uint64_t rtt_ns);

static inline bool srv_sick(const struct server *s, uint64_t now)
{
	return READ_ONCE(s->sick_until) > now;
}

int udp_socket(int rcvbuf, int sndbuf);
int set_nonblock(int fd);

#endif /* DNSFAST_NET_H */
