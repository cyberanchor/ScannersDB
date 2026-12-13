// SPDX-License-Identifier: MIT
/*
 * engine.c - producer, UDP workers, TCP fallback, controller.
 *
 * Life of a task inside a worker:
 *
 *   ingress ring --> slot (FREE -> PENDING) --sendmmsg--> INFLIGHT (wheel)
 *        INFLIGHT --reply ok--> sink.result --> FREE
 *        INFLIGHT --SERVFAIL/REFUSED/timeout--> PENDING (next server)
 *        INFLIGHT --TC=1 from an authoritative server--> PENDING, the next
 *                 attempt goes over the worker's pipelined TCP connection
 *        INFLIGHT --TC=1 from a resolver--> TCP queue --> FREE
 *        PENDING/INFLIGHT --retries exhausted--> sink.lost --> FREE
 *
 * An attempt over TCP is an attempt like any other: same slot, same timer
 * wheel, same retry rules; only its query is queued on a connection
 * (struct tconn) instead of being sent as a datagram, and its answer
 * arrives on that connection.
 *
 * A slot remembers the transaction ids of its last two attempts, so a late
 * answer to the previous attempt is still accepted after a retransmission
 * (slow servers are not turned into losses, and the RTT sample from that
 * attempt is unambiguous because every attempt has its own id: Karn's
 * problem does not arise).
 */
#include "engine.h"

#include <stdarg.h>

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

int g_stop;

void engine_request_stop(int level)
{
	int cur = __atomic_load_n(&g_stop, __ATOMIC_RELAXED);

	if (level > cur)
		__atomic_store_n(&g_stop, level, __ATOMIC_RELAXED);
}

#define BATCH		64		/* datagrams per sendmmsg/recvmmsg */
#define IN_RING		8192		/* tasks queued per worker */
#define EM_RING		(1u << 21)	/* 2 MiB of records per emitter */
#define WHEEL_BITS	13		/* 8192 x 1 ms > max RTO */
#define WHEEL_SIZE	(1u << WHEEL_BITS)
#define WHEEL_MASK	(WHEEL_SIZE - 1)
#define SCAN_PENDING	256		/* pending slots examined per send round */
/*
 * Queued TCP jobs before the workers stop taking new tasks: 4096 per TCP
 * thread, at most 16384 in all (~6 MB). 256 per thread was measured to
 * hold back plain UDP answers whenever TCP is slower than the TC=1 rate.
 */
#define TCP_BACKLOG	4096
#define TCP_BACKLOG_MAX	16384
#define REFILL_MAX	4096		/* tasks taken per refill() call */
/*
 * Pipelined TCP (RFC 7766) to authoritative servers that limit UDP. RRL
 * ("response rate limiting" in BIND, NSD, Knot) only applies to UDP, and
 * its empty TC=1 replies ("slips") tell a real client to ask over TCP. A
 * server measured in 2026 answered 50 of 200 UDP queries per second from
 * one address and every one of 600 per second over TCP. Every worker
 * keeps at most one connection per such server, sends up to TCP_PIPE
 * queries on it without waiting, and matches the answers by id, in any
 * order.
 */
#define TCP_CONN_MAX	256		/* pipelined connections per worker */
#define TCP_PIPE	64		/* queries in flight per connection */
#define TCP_OBUF	(TCP_PIPE * (DNS_QUERY_MAX + 2))
#define TCP_IBUF0	4096		/* first input buffer; grows to 2 + 65535 */
#define TCP_IDLE_NS	(10 * NSEC_PER_SEC)	/* we close idle connections */
#define TCP_CONNECT_NS	(3 * NSEC_PER_SEC)	/* a slower connect failed */
#define TCP_RTO_MIN_NS	(1000 * NSEC_PER_MSEC)	/* answers queue behind others */
#define TCP_FAILS_OFF	3		/* failed connections in a row: TCP off */
#define TCP_QMAX_PROBE	8		/* connections that served the limit: grow it */
#define TCP_QMAX_FREE	65536		/* a limit grown past this is no limit */
#define TCP_READS	16		/* reads per connection per event */

enum slot_state { SL_FREE, SL_PENDING, SL_INFLIGHT };

/**
 * struct slot - one in-flight question.
 * @node:     free list, pending list or wheel bucket (exactly one)
 * @t:        the task
 * @sent_ns:  send time of attempt txid[0] / txid[1]
 * @deadline: wheel tick at which the latest attempt times out
 * @srv:      server of attempt txid[0] / txid[1]
 * @txid:     ids of the latest and the previous attempt
 * @ntx:      how many entries of @txid are live (0..2)
 * @sends:    attempts sent for this task so far (UDP and TCP)
 * @rr:       position in the server set for the next pick
 */
struct slot {
	struct list_head node;
	struct task t;
	uint64_t sent_ns[2];
	uint64_t deadline;
	uint32_t srv[2];
	uint16_t txid[2];
	uint8_t ntx;
	uint8_t sends;
	uint8_t state;
	uint8_t formerr;
	uint8_t bogus;		/* a reply for it was dropped as malformed */
	uint8_t nsf;		/* SERVFAILs from the current server set */
	uint8_t tcp;		/* bit i: attempt txid[i] went over TCP */
	uint8_t tcpc;		/* bit i: and still holds a place in its pipeline */
	uint8_t want_tcp;	/* next attempt: TCP to srv[0], which sent TC=1 */
	uint16_t conn[2];	/* connection (index into w->tc) of a TCP attempt */
	uint32_t cgen[2];	/* that connection's generation when it was sent */
	uint32_t rr;
	uint64_t born_ns;	/* when the worker took the task */
};

/* Per worker, per server counters: written by one worker only. */
struct scnt {
	uint64_t sent, ans, to, err, slip;
};

struct wstat {
	uint64_t tasks, sent, recv, answered, nxdomain, nodata, servfail,
		 refused, formerr, timeouts, retries, lost, bogus, stray, tcp,
		 fallback, sendfail, slip, nxcut, nxaudit, nxbad,
		 done,		/* tasks finished: result, loss or skip */
		 lamecut, lameaudit, lamebad,
		 uncut,		/* /24s whose cut a failed check lifted */
		 tcpsent,	/* attempts sent over pipelined TCP */
		 tcpopen,	/* pipelined connections opened */
		 tcpdrop,	/* closed with queries in flight (retried) */
		 tcpfail;	/* connects that failed, connections that never answered */
};

struct engine;

/* What a worker found when asked for the slot of one unit (probe_answer). */
struct probe_res {
	bool found;
	uint8_t state, sends;
	uint32_t srv;		/* server of the latest attempt, UINT32_MAX: none */
	bool tcp;		/* that attempt went over TCP */
	uint64_t age_ns;
	struct task t;
};

enum { TC_FREE, TC_CONNECTING, TC_OPEN };

/**
 * struct tconn - a worker's pipelined TCP connection to one server.
 * @fd:       socket, -1 when free
 * @state:    TC_FREE, TC_CONNECTING or TC_OPEN
 * @want_out: EPOLLOUT is armed (connecting, or output waits)
 * @dirty:    on the worker's list of connections to flush
 * @inflight: attempts holding a place in the pipeline (see slot->tcpc)
 * @timeouts: attempts on it that timed out since its last answer
 * @srv:      server index
 * @gen:      bumped on every close; attempts remember it, so nothing that
 *            refers to an earlier connection in this entry is ever matched
 * @answered: answers received on it
 * @nsent:    queries queued on it in all
 * @opened_ns, @last_ns: when it was opened, last sent to or answered
 * @obuf/@olen/@ooff: queued queries (2-byte length prefixed), sent up to @ooff
 * @ibuf/@ilen/@icap: input being reassembled into messages
 */
struct tconn {
	int fd;
	uint8_t state;
	bool want_out;
	bool dirty;
	uint16_t inflight;
	uint16_t timeouts;
	uint32_t srv;
	uint32_t gen;
	uint32_t answered;
	uint32_t nsent;
	uint64_t opened_ns, last_ns;
	uint8_t *obuf;
	uint32_t olen, ooff;
	uint8_t *ibuf;
	uint32_t ilen, icap;
};

struct worker {
	struct engine *e;
	int id;
	int fd;
	int ep;				/* epoll set of the TCP connections */
	struct tconn *tc;		/* [TCP_CONN_MAX] */
	uint16_t *tcx;			/* [g_srv.n]: connection index + 1, 0: none */
	uint32_t ntc;			/* connections in use (read by the controller) */
	uint64_t tc_scan;		/* last connect-timeout / idle scan */
	uint32_t ndirty;
	uint16_t dirty[TCP_CONN_MAX];	/* connections with queries to send */
	pthread_t th;
	struct spsc in;
	struct eventcount in_ec;
	struct emitter em;
	struct slot *slots;
	uint32_t nslots;
	struct list_head free, pending;
	uint32_t inflight, npending;
	uint32_t *txmap;		/* txid -> slot index + 1 */
	struct list_head wheel[WHEEL_SIZE];
	uint64_t tick;
	struct rng rng;
	struct scnt *sc;		/* [g_srv.n] */
	struct wstat st;
	bool exited;
	bool send_blocked;
	bool tcp_throttled;		/* refill paused: TCP queue is full */
	uint32_t *setq;			/* slots held per server set (read by the controller) */
	uint32_t probe_ack;		/* probe_seq last answered (release) */
	struct probe_res probe;		/* its answer */

	struct mmsghdr txm[BATCH];
	struct iovec txv[BATCH];
	struct slot *txs[BATCH];
	uint8_t txb[BATCH][DNS_QUERY_MAX];
	struct mmsghdr rxm[BATCH];
	struct iovec rxv[BATCH];
	struct sockaddr_in rxa[BATCH];
	uint8_t (*rxb)[DNS_RX_MAX + WIRE_BUF];
} __cacheline_aligned;

/*
 * @srv: the server whose UDP reply sent the task here, asked first: a
 * resolver has the answer in its cache then (another one of the set would
 * recurse for it again, seconds for a slow zone).
 */
struct tcp_job {
	struct list_head node;
	uint32_t srv;
	struct task t;
};

struct tcpq {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	struct list_head jobs;
	uint64_t queued;
	uint32_t backlog;		/* queued or being asked (atomic) */
	bool closed;
};

struct tcp_thread {
	struct engine *e;
	pthread_t th;
	uint64_t cur_unit;		/* unit being asked, UNIT_NONE: idle (atomic) */
	struct emitter em;
	struct wstat st;
	struct scnt *sc;
	struct rng rng;
};

struct engine {
	const struct engine_cfg *cfg;
	struct source *src;
	struct sink *sink;
	struct writer *w;
	struct worker *wk;
	int nw;
	struct tcp_thread *tt;
	int nt;
	struct tcpq tq;
	struct gcra global;
	struct eventcount space_ec;	/* workers -> producer: ring has room */
	int src_done;			/* producer finished (atomic) */
	int src_error;
	int workers_done;
	int all_done;
	uint64_t produced;
	uint64_t unit_hi;		/* last unit handed out + 1 (atomic), 0: none yet */
	uint64_t t0;
	/* workers look for the slot of probe_unit when probe_seq changes */
	uint64_t probe_unit;		/* atomic */
	uint32_t probe_seq;		/* release / acquire */
	/* controller-private */
	uint32_t nsick;			/* servers sick at the last control() */
	uint32_t ntcpmode;		/* servers moved to TCP in this run */
	uint64_t lw_seen, lw_since;	/* last low watermark and when it moved */
	char *sf_tmp;			/* --stats-file path + ".tmp" */
	uint64_t sf_last;		/* time of the last snapshot */
	struct engine_stats sf_prev;	/* totals at the last snapshot */
	bool sf_warned;
};

/* ---------------------------------------------------------------------- */
/* Small helpers                                                          */
/* ---------------------------------------------------------------------- */

static inline uint64_t ns_to_tick(uint64_t ns)
{
	return ns / NSEC_PER_MSEC;
}

static inline bool same_addr(const struct sockaddr_in *a,
			     const struct sockaddr_in *b)
{
	return a->sin_addr.s_addr == b->sin_addr.s_addr &&
	       a->sin_port == b->sin_port;
}

#define STAT_INC(w, f) WRITE_ONCE((w)->st.f, (w)->st.f + 1)
#define SCNT_INC(sc, i, f) WRITE_ONCE((sc)[i].f, (sc)[i].f + 1)

static inline int stop_level(void)
{
	return __atomic_load_n(&g_stop, __ATOMIC_RELAXED);
}

static uint16_t txid_alloc(struct worker *w, uint32_t slot_idx)
{
	for (;;) {
		uint16_t id = (uint16_t)rng_next(&w->rng);

		for (int probe = 0; probe < 64; probe++, id++) {
			if (!w->txmap[id]) {
				w->txmap[id] = slot_idx + 1;
				return id;
			}
		}
	}
}

static inline void txid_release(struct worker *w, uint16_t id)
{
	DBG_ASSERT(w->txmap[id] != 0);
	w->txmap[id] = 0;
}

static inline uint32_t slot_index(struct worker *w, struct slot *s)
{
	return (uint32_t)(s - w->slots);
}

/*
 * Attempt @i of @s gives up its place in its TCP pipeline (it was answered,
 * timed out or ends). Nothing is owed when that connection was closed
 * since: its generation moved on and its count started again from zero.
 */
static void att_unpipe(struct worker *w, struct slot *s, int i)
{
	struct tconn *c;

	if (!(s->tcpc & (1u << i)))
		return;
	s->tcpc &= (uint8_t)~(1u << i);
	c = &w->tc[s->conn[i]];
	if (c->gen != s->cgen[i])
		return;
	DBG_ASSERT(c->inflight > 0);
	if (c->inflight)
		c->inflight--;
}

/* End attempt @i of @s: its transaction id and its pipeline place. */
static void att_release(struct worker *w, struct slot *s, int i)
{
	txid_release(w, s->txid[i]);
	att_unpipe(w, s, i);
	s->tcp &= (uint8_t)~(1u << i);
}

/* The latest attempt becomes the previous one: [0] -> [1]. */
static void att_shift(struct slot *s)
{
	s->txid[1] = s->txid[0];
	s->srv[1] = s->srv[0];
	s->sent_ns[1] = s->sent_ns[0];
	s->conn[1] = s->conn[0];
	s->cgen[1] = s->cgen[0];
	s->tcp = (uint8_t)((s->tcp & 1u) << 1);
	s->tcpc = (uint8_t)((s->tcpc & 1u) << 1);
}

/* Undo att_shift() once attempt 0 is released: [1] -> [0]. */
static void att_unshift(struct slot *s)
{
	s->txid[0] = s->txid[1];
	s->srv[0] = s->srv[1];
	s->sent_ns[0] = s->sent_ns[1];
	s->conn[0] = s->conn[1];
	s->cgen[0] = s->cgen[1];
	s->tcp = (uint8_t)(s->tcp >> 1);
	s->tcpc = (uint8_t)(s->tcpc >> 1);
}

/* Unlink from whatever list the slot is on and keep the counters right. */
static void slot_unlink(struct worker *w, struct slot *s)
{
	DBG_ASSERT(s->state <= SL_INFLIGHT);
	if (s->state == SL_PENDING) {
		DBG_ASSERT(w->npending > 0);
		WRITE_ONCE(w->npending, w->npending - 1);	/* read by the controller */
	} else if (s->state == SL_INFLIGHT) {
		DBG_ASSERT(w->inflight > 0);
		WRITE_ONCE(w->inflight, w->inflight - 1);	/* read by the controller */
	}
	list_del_init(&s->node);
}

static void slot_free(struct worker *w, struct slot *s)
{
	if (s->state != SL_FREE)
		WRITE_ONCE(w->setq[s->t.srvset], w->setq[s->t.srvset] - 1);
	slot_unlink(w, s);
	for (int i = 0; i < s->ntx; i++)
		att_release(w, s, i);
	s->ntx = 0;
	s->want_tcp = 0;
	s->state = SL_FREE;
	list_add(&s->node, &w->free);
}

static void slot_pend(struct worker *w, struct slot *s, bool front)
{
	slot_unlink(w, s);
	s->state = SL_PENDING;
	if (front)
		list_add(&s->node, &w->pending);
	else
		list_add_tail(&s->node, &w->pending);
	WRITE_ONCE(w->npending, w->npending + 1);
}

static void slot_arm(struct worker *w, struct slot *s, uint64_t deadline_ns)
{
	uint64_t tk = ns_to_tick(deadline_ns);

	if (tk <= w->tick)
		tk = w->tick + 1;
	if (tk >= w->tick + WHEEL_SIZE)
		tk = w->tick + WHEEL_SIZE - 1;
	slot_unlink(w, s);
	s->state = SL_INFLIGHT;
	s->deadline = tk;
	list_add_tail(&s->node, &w->wheel[tk & WHEEL_MASK]);
	WRITE_ONCE(w->inflight, w->inflight + 1);
}

/* ---------------------------------------------------------------------- */
/* --events: per-task event log of a sample                               */
/* ---------------------------------------------------------------------- */

static struct {
	FILE *f;
	uint32_t sample;
	uint64_t t0;
} g_ev;

int evlog_open(const char *path, uint32_t sample)
{
	time_t now = time(NULL);
	char ts[32];
	struct tm tm;

	g_ev.f = fopen(path, "a");
	if (!g_ev.f)
		return -1;
	setvbuf(g_ev.f, NULL, _IOFBF, 1 << 16);
	g_ev.sample = sample ? sample : 1;
	g_ev.t0 = wall_ns();
	gmtime_r(&now, &tm);
	strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);
	fprintf(g_ev.f, "# %s dnsfast %s events, 1 task in %u: seconds phase thread "
		"unit name event\n", ts, DNSFAST_VERSION, g_ev.sample);
	return 0;
}

void evlog_close(void)
{
	if (g_ev.f && fclose(g_ev.f))
		pr_warn("--events: %s", strerror(errno));
	g_ev.f = NULL;
}

static void task_name(const struct task *t, char *buf, size_t n);

/* Is @t in the sample? Units hash evenly; unit-less tasks (the discovery) by name. */
static bool ev_pick(const struct task *t)
{
	uint64_t k = t->unit != UNIT_NONE ? t->unit
					  : fnv1a64(FNV1A64_INIT, t->qname, t->qlen);

	k *= 0x9e3779b97f4a7c15ull;
	return (k >> 32) % g_ev.sample == 0;
}

/* One line; a single fprintf, so lines of different threads never mix. */
static void __attribute__((format(printf, 5, 6)))
ev_log(const struct engine *e, const char *thr, int id, const struct task *t,
       const char *fmt, ...)
{
	char name[300], msg[512];
	va_list ap;

	task_name(t, name, sizeof(name));
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	fprintf(g_ev.f, "%.3f\t%s\t%s%d\t%lld\t%s\t%s\n",
		(double)(wall_ns() - g_ev.t0) / 1e9, e->cfg->phase, thr, id,
		t->unit == UNIT_NONE ? -1LL : (long long)t->unit, name, msg);
}

#define EV(w, t, ...) do { if (unlikely((t)->flags & TASK_F_EVLOG)) \
	ev_log((w)->e, "w", (w)->id, (t), __VA_ARGS__); } while (0)
#define EVT(tt, t, ...) do { if (unlikely((t)->flags & TASK_F_EVLOG)) \
	ev_log((tt)->e, "tcp", (int)((tt) - (tt)->e->tt), (t), __VA_ARGS__); } while (0)

static const char *srv_label(uint32_t i)
{
	return i < g_srv.n ? g_srv.s[i].label : "-";
}

/*
 * Where a task starts in its server set. Every PTR task of one /24 starts
 * at the same server: with several resolvers, each /24's delegation and
 * negative answers are then cached by one of them, not fetched by all.
 * Everything else starts anywhere.
 */
static uint32_t home_rr(const struct task *t, struct rng *r)
{
	if (t->qtype == DNS_T_PTR && t->ip) {
		uint32_t x = (t->ip >> 8) * 0x9e3779b1u;

		return x ^ (x >> 16);
	}
	return (uint32_t)rng_next(r);
}

/* ---------------------------------------------------------------------- */
/* Final outcomes                                                         */
/* ---------------------------------------------------------------------- */

static void finish_result(struct worker *w, struct slot *s,
			  const struct dns_msg *m, uint32_t srv, uint64_t rtt)
{
	struct sink *k = w->e->sink;

	STAT_INC(w, done);
	EV(w, &s->t, "done: rcode %u, %u answers, from %s", (unsigned)m->rcode,
	   (unsigned)m->ancount, srv_label(srv));
	k->result(k, &w->em, &s->t, m, srv, rtt);
	slot_free(w, s);
}

static void finish_lost(struct worker *w, struct slot *s, const char *why)
{
	struct sink *k = w->e->sink;

	STAT_INC(w, lost);
	STAT_INC(w, done);
	EV(w, &s->t, "lost: %s after %u sends", why, s->sends);
	TRACE_EVENT(TR_LOST, s->srv[0]);
	k->lost(k, &w->em, &s->t, why);
	slot_free(w, s);
}

/* Authoritative path failed or is unusable: re-ask a recursive resolver. */
static void fallback_recursive(struct worker *w, struct slot *s)
{
	STAT_INC(w, fallback);
	EV(w, &s->t, "fallback to the resolvers after %u sends", s->sends);
	TRACE_EVENT(TR_FALLBACK, s->srv[0]);
	for (int i = 0; i < s->ntx; i++)
		att_release(w, s, i);
	s->ntx = 0;
	WRITE_ONCE(w->setq[s->t.srvset], w->setq[s->t.srvset] - 1);
	WRITE_ONCE(w->setq[0], w->setq[0] + 1);
	s->t.srvset = 0;
	s->t.flags |= TASK_F_FALLBACK;
	s->sends = 0;
	s->nsf = 0;
	s->formerr = 0;
	s->want_tcp = 0;
	s->rr = home_rr(&s->t, &w->rng);
	slot_pend(w, s, true);
}

static bool retries_left(const struct worker *w, const struct slot *s)
{
	return s->sends <= (unsigned)w->e->cfg->retries;
}

static bool is_auth_task(const struct slot *s)
{
	return s->t.srvset != 0 && g_srv.s[g_srv.sets[s->t.srvset].idx[0]].kind ==
	       SRV_AUTH;
}

/* A failed attempt (error rcode or timeout) of the latest txid. */
static void attempt_failed(struct worker *w, struct slot *s, const char *why)
{
	if (retries_left(w, s)) {
		STAT_INC(w, retries);
		EV(w, &s->t, "retry (%s)", why);
		TRACE_EVENT(TR_RETRY, s->srv[0]);
		slot_pend(w, s, false);
	} else if (is_auth_task(s) && !(s->t.flags & TASK_F_FALLBACK)) {
		fallback_recursive(w, s);
	} else {
		finish_lost(w, s, why);
	}
}

/* ---------------------------------------------------------------------- */
/* TCP hand-off                                                           */
/* ---------------------------------------------------------------------- */

static void tcp_enqueue(struct engine *e, const struct task *t, uint32_t srv)
{
	struct tcp_job *j = xmalloc(sizeof(*j));

	j->srv = srv;
	j->t = *t;
	pthread_mutex_lock(&e->tq.lock);
	list_add_tail(&j->node, &e->tq.jobs);
	e->tq.queued++;
	__atomic_fetch_add(&e->tq.backlog, 1, __ATOMIC_RELAXED);
	pthread_cond_signal(&e->tq.cond);
	pthread_mutex_unlock(&e->tq.lock);
}

/* ---------------------------------------------------------------------- */
/* NXDOMAIN-cut audit                                                     */
/* ---------------------------------------------------------------------- */

#define NXBAD_REPORTED	10	/* audit failures shown one by one */

static bool answer_has_type(const struct dns_msg *m, uint16_t type);

/*
 * A task asked although its /24 was NXDOMAIN (TASK_F_NXAUDIT) has its final
 * reply: by RFC 8020 it must be NXDOMAIN too. Anything else means a server
 * on the way answers NXDOMAIN for an empty non-terminal (RFC 8020 section
 * 4), so the cut dropped real names of that /24.
 */
static void nx_audit_check(const struct engine_cfg *cfg, struct wstat *st,
			   const struct task *t, const struct dns_msg *m)
{
	static uint32_t shown, shown_lame;
	bool lifted;
	uint32_t k;
	char ip[16];

	if (t->flags & TASK_F_LAMEAUDIT) {
		/* any final reply: a server of the "lame" /24 works after all */
		WRITE_ONCE(st->lamebad, st->lamebad + 1);
		lifted = cfg->audit_fail && cfg->audit_fail(cfg->audit_ctx, t);
		if (lifted)
			WRITE_ONCE(st->uncut, st->uncut + 1);
		k = __atomic_fetch_add(&shown_lame, 1, __ATOMIC_RELAXED);
		if (k >= NXBAD_REPORTED)
			return;
		ip4_text(t->ip, ip);
		pr_warn("lame-cut audit: %s was answered (rcode %u) although its /24 "
			"looked lame (NS query and probe failed): its servers answer "
			"now and then; the rest of that /24 is asked, and the next "
			"pass asks what was cut before%s", ip, (unsigned)m->rcode,
			k + 1 == NXBAD_REPORTED ?
			" (further audit failures are only counted)" : "");
		return;
	}
	/*
	 * A PTR record under a /24 that was NXDOMAIN: the server gets empty
	 * non-terminals wrong. An empty NOERROR (NODATA) from such a server
	 * hides no PTR, so it does not count.
	 */
	if (!(t->flags & TASK_F_NXAUDIT) || m->rcode != DNS_R_NOERROR ||
	    !answer_has_type(m, DNS_T_PTR))
		return;
	WRITE_ONCE(st->nxbad, st->nxbad + 1);
	lifted = cfg->audit_fail && cfg->audit_fail(cfg->audit_ctx, t);
	if (lifted)
		WRITE_ONCE(st->uncut, st->uncut + 1);
	k = __atomic_fetch_add(&shown, 1, __ATOMIC_RELAXED);
	if (k >= NXBAD_REPORTED)
		return;
	ip4_text(t->ip, ip);
	pr_warn("nx-cut audit: %s has a PTR although its /24 was NXDOMAIN; a "
		"server answers NXDOMAIN for empty non-terminals: the rest of that "
		"/24 is asked, but its addresses cut before this check were "
		"printed as NXDOMAIN: sweep that /24 again with --no-nx-cut%s", ip,
		k + 1 == NXBAD_REPORTED ?
		" (further audit failures are only counted)" : "");
}

/* ---------------------------------------------------------------------- */
/* Receive path                                                           */
/* ---------------------------------------------------------------------- */

static bool answer_has_type(const struct dns_msg *m, uint16_t type)
{
	for (unsigned i = 0; i < m->nan; i++)
		if (dns_type_answers(m->rr[i].type, type))
			return true;
	return false;
}

/* RFC 6891 7 / 6.1.3: FORMERR or BADVERS to a query with OPT */
static bool edns_refused(const struct dns_msg *m)
{
	return m->rcode == DNS_R_FORMERR || m->rcode == DNS_R_BADVERS;
}

static bool tcp_usable(const struct worker *w, const struct server *sv,
		       uint64_t now);

/*
 * reply_common() - handle the reply to attempt @which of @s.
 * @via_tcp: it came on the attempt's TCP connection (tc_frame()), else
 *           as a datagram from the attempt's server (handle_reply())
 */
static void reply_common(struct worker *w, struct slot *s, int which,
			 const uint8_t *buf, size_t len, uint64_t now,
			 bool via_tcp)
{
	struct dns_msg m;
	const char *why = NULL;
	uint32_t srv = s->srv[which];
	bool slip;

	if (dns_parse(&m, buf, len) || !dns_reply_ok(&m)) {
		STAT_INC(w, bogus);
		s->bogus = 1;	/* lost later: say "bogus", not "timeout" */
		return;
	}
	if (!dns_question_matches(&m, s->t.qname, s->t.qlen, s->t.qtype) &&
	    !(edns_refused(&m) && m.qdcount == 0)) {
		STAT_INC(w, bogus);
		return;
	}
	/*
	 * TC=1 from an authoritative server: an RRL "slip" (see below). It
	 * proves the server is up (RTT sample) but is no answer: counted as
	 * one, the rate controller saw a server that sheds load as one that
	 * answers, and its cut (0.9 x answered/s) stayed too high.
	 */
	slip = !via_tcp && (m.flags & DNS_F_TC) && g_srv.s[srv].kind == SRV_AUTH &&
	       (m.rcode == DNS_R_NOERROR || m.rcode == DNS_R_NXDOMAIN);
	STAT_INC(w, recv);
	if (!slip)
		SCNT_INC(w->sc, srv, ans);
	/*
	 * A TCP answer waited behind the others of its pipeline (and the
	 * first one behind the handshake): it would only inflate the UDP RTT
	 * estimate that every timeout is computed from.
	 */
	if (!via_tcp)
		srv_rtt_sample(&g_srv.s[srv], now - s->sent_ns[which]);
	EV(w, &s->t, "reply from %s%s: rcode %u%s%s, %u answers, %.1f ms%s",
	   srv_label(srv), via_tcp ? " over TCP" : "", (unsigned)m.rcode,
	   m.flags & DNS_F_TC ? " TC" : "",
	   m.flags & DNS_F_AA ? " AA" : "", (unsigned)m.ancount,
	   (double)(now - s->sent_ns[which]) / 1e6,
	   which ? " (to the previous attempt)" : "");

	switch (m.rcode) {
	case DNS_R_NOERROR:
	case DNS_R_NXDOMAIN:
		/*
		 * TC=1, or an empty NOERROR without the SOA that RFC 2308
		 * section 3 asks for: some anycast resolvers (1.1.1.1 seen
		 * in 2026) send that instead of TC=1 when the answer does
		 * not fit. TCP gets the real answer; it is never looped.
		 */
		if (slip) {
			/*
			 * TC=1 from an authoritative server: a PTR answer that
			 * does not fit 1232 bytes is rare, the RRL "slip" (BIND,
			 * Knot, NSD) is not: a server that limits UDP answers
			 * from one address sends an empty TC=1 reply instead of
			 * the answer, so that a real client asks over TCP, which
			 * RRL never limits (RFC 7766, RFC 9210). The next attempt
			 * goes to the same server over this worker's pipelined
			 * connection, right away; the controller moves the whole
			 * server to TCP once it slips more often.
			 *
			 * Without pipelined TCP (--no-tcp-pipeline, or TCP to
			 * that server failed): count it as a loss, so the
			 * controller slows down for that server, and retry over
			 * UDP; after the retries the resolver path asks. (One
			 * connection per query in two threads, as before 2026-12,
			 * stopped every worker for minutes against the RIRs.)
			 */
			STAT_INC(w, slip);
			SCNT_INC(w->sc, srv, slip);
			TRACE_EVENT(TR_SLIP, srv);
			if (which == 1) {
				att_release(w, s, 1);
				s->ntx = 1;
				return;
			}
			if (tcp_usable(w, &g_srv.s[srv], now)) {
				EV(w, &s->t, "TC=1: the next attempt goes over TCP");
				s->want_tcp = 1;
				slot_pend(w, s, true);
				return;
			}
			attempt_failed(w, s, "tc");
			return;
		}
		if (!via_tcp &&
		    ((m.flags & DNS_F_TC) ||
		     (m.rcode == DNS_R_NOERROR && m.ancount == 0 &&
		      m.nscount == 0 &&
		      g_srv.s[srv].kind == SRV_RECURSIVE &&
		      !READ_ONCE(g_srv.s[srv].nosoa_off)))) {
			STAT_INC(w, tcp);
			EV(w, &s->t, "to the TCP queue");
			TRACE_EVENT(TR_HANDOFF, srv);
			if (!(m.flags & DNS_F_TC))
				s->t.flags |= TASK_F_NOSOA;
			tcp_enqueue(w->e, &s->t, srv);
			slot_free(w, s);
			return;
		}
		if (g_srv.s[srv].kind == SRV_AUTH) {
			/* referral / lame answer, or RFC 2317 CNAME */
			if (!(m.flags & DNS_F_AA) ||
			    (m.rcode == DNS_R_NOERROR &&
			     answer_has_type(&m, DNS_T_CNAME) &&
			     !answer_has_type(&m, s->t.qtype))) {
				fallback_recursive(w, s);
				return;
			}
		}
		if (m.rcode == DNS_R_NXDOMAIN)
			STAT_INC(w, nxdomain);
		else if (!answer_has_type(&m, s->t.qtype))
			STAT_INC(w, nodata);
		else
			STAT_INC(w, answered);
		if (m.rcode == DNS_R_NOERROR && m.cname_loop &&
		    !answer_has_type(&m, s->t.qtype)) {
			/* RFC 1034 3.6.2: a looping chain is a failure, not NODATA */
			why = "cname-loop";
			break;
		}
		nx_audit_check(w->e->cfg, &w->st, &s->t, &m);
		finish_result(w, s, &m, srv, now - s->sent_ns[which]);
		return;
	case DNS_R_FORMERR:
	case DNS_R_BADVERS:
		STAT_INC(w, formerr);
		if (!(s->t.flags & TASK_F_NOEDNS) && w->e->cfg->edns) {
			/* RFC 6891 section 7: retry without OPT, same server */
			s->t.flags |= TASK_F_NOEDNS;
			if (which == 0) {
				s->formerr = 1;	/* reuse s->srv[0] */
				slot_pend(w, s, true);
			} else {
				att_release(w, s, 1);
				s->ntx = 1;
			}
			return;
		}
		break;
	case DNS_R_SERVFAIL:
		STAT_INC(w, servfail);
		break;
	case DNS_R_REFUSED:
		STAT_INC(w, refused);
		break;
	default:
		STAT_INC(w, servfail);
		break;
	}
	SCNT_INC(w->sc, srv, err);
	if (which == 1) {
		/* the previous attempt failed; the latest one is still out */
		att_release(w, s, 1);
		s->ntx = 1;
		return;
	}
	/*
	 * SERVFAIL from a recursive resolver ends its own retries already
	 * (a lame zone); asking again mostly repeats it. Past
	 * --servfail-retries the task leaves this server set: an
	 * authoritative task falls back to the resolvers, any other is lost.
	 */
	if (m.rcode == DNS_R_SERVFAIL && w->e->cfg->servfail_retries >= 0 &&
	    ++s->nsf > (unsigned)w->e->cfg->servfail_retries) {
		EV(w, &s->t, "SERVFAIL %u times: no more retries here", s->nsf);
		if (is_auth_task(s) && !(s->t.flags & TASK_F_FALLBACK))
			fallback_recursive(w, s);
		else
			finish_lost(w, s, "SERVFAIL");
		return;
	}
	{
		char rb[16];

		attempt_failed(w, s, why ? why : dns_rcode_name(m.rcode, rb));
	}
}

/* A datagram from @from: find its attempt by id, check the source. */
static void handle_reply(struct worker *w, const uint8_t *buf, size_t len,
			 const struct sockaddr_in *from, uint64_t now)
{
	struct slot *s;
	uint32_t v, srv;
	uint16_t id;
	int which;

	if (len < DNS_HDR_LEN) {
		STAT_INC(w, bogus);
		return;
	}
	id = (uint16_t)((buf[0] << 8) | buf[1]);
	v = w->txmap[id];
	if (!v) {
		STAT_INC(w, stray);
		return;
	}
	s = &w->slots[v - 1];
	if (s->ntx > 0 && s->txid[0] == id)
		which = 0;
	else if (s->ntx > 1 && s->txid[1] == id)
		which = 1;
	else {
		STAT_INC(w, stray);
		return;
	}
	if (s->tcp & (1u << which)) {
		/* a late datagram for an id that now belongs to a TCP attempt */
		STAT_INC(w, stray);
		return;
	}
	srv = s->srv[which];
	if (!same_addr(from, &g_srv.s[srv].sa)) {
		STAT_INC(w, bogus);	/* right id, wrong source: spoof */
		TRACE_EVENT(TR_BOGUS, srv);
		return;
	}
	reply_common(w, s, which, buf, len, now, false);
}

/* Returns the number of datagrams read (0: the socket was empty). */
static int recv_all(struct worker *w)
{
	int total = 0;

	for (int round = 0; round < 32; round++) {
		uint64_t now;
		int n;

		for (int i = 0; i < BATCH; i++) {
			w->rxm[i].msg_hdr.msg_namelen = sizeof(w->rxa[i]);
			w->rxm[i].msg_hdr.msg_flags = 0;
		}
		TRACE_BEGIN(tr_recv);
		n = recvmmsg(w->fd, w->rxm, BATCH, MSG_DONTWAIT, NULL);
		if (n <= 0)
			return total;
		total += n;
		now = now_ns();
		for (int i = 0; i < n; i++) {
			if (w->rxm[i].msg_hdr.msg_flags & MSG_TRUNC) {
				STAT_INC(w, bogus);
				continue;
			}
			handle_reply(w, w->rxb[i], w->rxm[i].msg_len, &w->rxa[i], now);
		}
		TRACE_END(tr_recv, TR_RECV, n);
		if (n < BATCH)
			return total;
	}
	return total;
}

/* ---------------------------------------------------------------------- */
/* Pipelined TCP (RFC 7766) to servers that limit UDP                     */
/* ---------------------------------------------------------------------- */

/* Pipelined TCP is on for this run, and @sv may use it at @now. */
static bool tcp_usable(const struct worker *w, const struct server *sv,
		       uint64_t now)
{
	return !w->e->cfg->no_tcp_pipeline && sv->kind == SRV_AUTH &&
	       READ_ONCE(sv->tcp_off_until) <= now;
}

static inline uint32_t tc_index(const struct worker *w, const struct tconn *c)
{
	return (uint32_t)(c - w->tc);
}

/* Room for one more query: pipeline depth and output buffer. */
static inline bool tc_room(const struct tconn *c)
{
	return c->inflight < TCP_PIPE &&
	       c->olen - c->ooff + 2 + DNS_QUERY_MAX <= TCP_OBUF;
}

/*
 * A connection to @sv broke before it answered anything. After
 * TCP_FAILS_OFF in a row the server is asked over UDP only, for 30 s,
 * doubling up to 10 min; an answer over TCP resets both. Workers race
 * here harmlessly: at worst the back-off doubles twice.
 */
static void tcp_failed(struct server *sv, uint64_t now)
{
	uint32_t n = __atomic_add_fetch(&sv->tcp_fails, 1, __ATOMIC_RELAXED);
	uint32_t ms;

	if (n < TCP_FAILS_OFF)
		return;
	ms = READ_ONCE(sv->tcp_off_ms);
	ms = ms ? MIN(ms * 2, 600000u) : 30000u;
	WRITE_ONCE(sv->tcp_off_ms, ms);
	WRITE_ONCE(sv->tcp_fails, 0u);
	WRITE_ONCE(sv->tcp_off_until, now + (uint64_t)ms * NSEC_PER_MSEC);
	pr_debug("%s: %u TCP connections in a row failed: UDP only for %u s",
		 sv->label, n, ms / 1000);
}

/*
 * tcp_qmax_ok() - a connection to @sv carried its @qmax queries and every
 * one of them was answered.
 *
 * The limit is learned from one connection that the server ended early,
 * and a reset for any other reason (a restart, a middlebox, a busy
 * server) looks just like a limit. So after TCP_QMAX_PROBE connections
 * like this one since the server last ended one early, a quarter more is
 * allowed: a real limit costs one connection's surplus per probe (asked
 * again at once), a wrong one is gone within a few dozen connections.
 * Measured 2026-12-13: Charter's servers answer 192 queries on one
 * connection, but resets taught a limit of 6 that never grew back, and
 * the TCP rate to them halved, the sweep with it. Workers race here
 * harmlessly: at worst a step is taken twice or lost.
 */
static void tcp_qmax_ok(struct server *sv, uint32_t qmax)
{
	if (__atomic_add_fetch(&sv->tcp_qok, 1, __ATOMIC_RELAXED) < TCP_QMAX_PROBE)
		return;
	WRITE_ONCE(sv->tcp_qok, 0u);
	qmax = qmax >= TCP_QMAX_FREE ? 0 : qmax + MAX(qmax / 4, 1u);
	WRITE_ONCE(sv->tcp_qmax, qmax);
	pr_debug("%s: %u TCP connections answered all their queries: up to %u "
		 "per connection now (0: no limit)", sv->label, TCP_QMAX_PROBE, qmax);
}

static void tc_epoll_out(struct worker *w, struct tconn *c, bool out)
{
	struct epoll_event ev = {
		.events = EPOLLIN | EPOLLRDHUP | (out ? EPOLLOUT : 0),
		.data.u32 = tc_index(w, c) + 1,
	};

	if (c->want_out != out && !epoll_ctl(w->ep, EPOLL_CTL_MOD, c->fd, &ev))
		c->want_out = out;
}

/*
 * tc_close() - close @c.
 * @failed: it broke before answering anything (a refused or timed out
 *          connect, a server that accepts and never answers): counts
 *          towards asking that server over UDP only
 * @peer:   the server ended it: EOF, or a reset (a server that closes
 *          with pipelined queries still unread in its socket sends RST)
 *
 * Its attempts still in flight can never be answered now: they fail at
 * once and are retried like a timeout (without blaming the server: a
 * server may close after N queries or when idle, RFC 7766 section 6.2.3)
 * instead of waiting for their timer.
 */
static void tc_close(struct worker *w, struct tconn *c, bool failed,
		     bool peer, uint64_t now)
{
	uint32_t ci = tc_index(w, c), gen = c->gen;
	bool orphans = c->inflight > 0;
	struct server *sv = &g_srv.s[c->srv];

	DBG_ASSERT(c->state != TC_FREE);
	/*
	 * The server ended it with queries in flight after answering some:
	 * it serves that many per connection (NSD tcp-query-count, servers
	 * that answer one query per connection). No connection to it carries
	 * more for now, or every close would throw away a pipeline's worth;
	 * tcp_qmax_ok() lets the limit grow again. A connection that we gave
	 * up on (late answers, garbage) says nothing about a limit.
	 */
	if (orphans && peer && !failed && c->answered) {
		uint32_t q = READ_ONCE(sv->tcp_qmax);

		WRITE_ONCE(sv->tcp_qok, 0u);
		if (!q || c->answered < q) {
			WRITE_ONCE(sv->tcp_qmax, c->answered);
			pr_debug("%s closed a TCP connection after %u answers with %u "
				 "queries in flight: at most %u per connection from now on",
				 sv->label, c->answered, c->inflight, c->answered);
		}
	}
	epoll_ctl(w->ep, EPOLL_CTL_DEL, c->fd, NULL);
	close(c->fd);
	c->fd = -1;
	if (w->tcx[c->srv] == ci + 1)
		w->tcx[c->srv] = 0;
	c->state = TC_FREE;
	c->gen++;
	c->inflight = 0;
	c->olen = c->ooff = c->ilen = 0;
	c->want_out = false;
	c->dirty = false;
	WRITE_ONCE(w->ntc, w->ntc - 1);
	if (failed) {
		STAT_INC(w, tcpfail);
		tcp_failed(sv, now);
	}
	if (!orphans)
		return;
	STAT_INC(w, tcpdrop);
	TRACE_EVENT(TR_TCPDROP, c->srv);
	for (uint32_t i = 0; i < w->nslots; i++) {
		struct slot *s = &w->slots[i];

		if (s->state != SL_INFLIGHT || !s->ntx || !(s->tcp & 1u) ||
		    s->conn[0] != ci || s->cgen[0] != gen)
			continue;
		s->tcpc &= (uint8_t)~1u;	/* the count was reset above */
		EV(w, &s->t, "TCP connection to %s closed with the query in flight",
		   srv_label(s->srv[0]));
		attempt_failed(w, s, "tcp-closed");
	}
}

/*
 * tc_get() - a connection to server @srv with room for one more query.
 * @fail: out: none can be had now (socket or connect error, every entry
 *        busy): the caller asks over UDP instead
 *
 * Return: the open (or opening) connection, a new one, or NULL: the
 * pipeline is full (*fail false: wait for answers) or *fail.
 */
static struct tconn *tc_get(struct worker *w, uint32_t srv, uint64_t now,
			    bool *fail)
{
	struct server *sv = &g_srv.s[srv];
	struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLRDHUP };
	uint32_t i, victim = UINT32_MAX;
	uint64_t oldest = UINT64_MAX;
	struct tconn *c;
	int fd, one = 1;

	*fail = false;
	if (w->tcx[srv]) {
		uint32_t qmax = READ_ONCE(sv->tcp_qmax);

		c = &w->tc[w->tcx[srv] - 1];
		if (!qmax || c->nsent < qmax)
			return tc_room(c) ? c : NULL;
		if (c->inflight || c->ooff < c->olen)
			return NULL;	/* used up: its last answers first */
		if (c->answered >= c->nsent)
			tcp_qmax_ok(sv, qmax);	/* it served them all: try more */
		tc_close(w, c, false, false, now);	/* a fresh one */
	}
	/* a free entry, else the open one that has been idle longest */
	for (i = 0; i < TCP_CONN_MAX; i++) {
		c = &w->tc[i];
		if (c->state == TC_FREE)
			break;
		if (c->state == TC_OPEN && !c->inflight && c->ooff == c->olen &&
		    c->last_ns < oldest) {
			oldest = c->last_ns;
			victim = i;
		}
	}
	if (i == TCP_CONN_MAX) {
		if (victim == UINT32_MAX) {
			*fail = true;
			return NULL;
		}
		tc_close(w, &w->tc[victim], false, false, now);
		i = victim;
	}
	c = &w->tc[i];
	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		*fail = true;
		return NULL;
	}
	/* queries are small and must not wait for more to fill a segment */
	(void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	if (connect(fd, (const struct sockaddr *)&sv->sa, sizeof(sv->sa)) &&
	    errno != EINPROGRESS) {
		close(fd);
		STAT_INC(w, tcpfail);
		tcp_failed(&g_srv.s[srv], now);
		*fail = true;
		return NULL;
	}
	ev.data.u32 = i + 1;
	if (epoll_ctl(w->ep, EPOLL_CTL_ADD, fd, &ev)) {
		close(fd);
		*fail = true;
		return NULL;
	}
	if (!c->obuf) {
		c->obuf = xmalloc(TCP_OBUF);
		/* zeroed slack: the parser may read WIRE_BUF past a message */
		c->ibuf = xcalloc(1, TCP_IBUF0 + WIRE_BUF);
		c->icap = TCP_IBUF0;
	}
	c->fd = fd;
	c->state = TC_CONNECTING;	/* EPOLLOUT says when it is up */
	c->want_out = true;
	c->dirty = false;
	c->srv = srv;
	c->inflight = 0;
	c->timeouts = 0;
	c->answered = 0;
	c->nsent = 0;
	c->olen = c->ooff = c->ilen = 0;
	c->opened_ns = c->last_ns = now;
	w->tcx[srv] = (uint16_t)(i + 1);
	WRITE_ONCE(w->ntc, w->ntc + 1);
	STAT_INC(w, tcpopen);
	TRACE_EVENT(TR_TCPCONN, srv);
	return c;
}

/* Send what @c has queued. Return: false if it had to be closed. */
static bool tc_flush(struct worker *w, struct tconn *c, uint64_t now)
{
	while (c->ooff < c->olen) {
		ssize_t n = send(c->fd, c->obuf + c->ooff, c->olen - c->ooff,
				 MSG_NOSIGNAL | MSG_DONTWAIT);

		if (n > 0) {
			c->ooff += (uint32_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			tc_epoll_out(w, c, true);
			return true;
		}
		tc_close(w, c, !c->answered,
			 n < 0 && (errno == EPIPE || errno == ECONNRESET), now);
		return false;
	}
	c->olen = c->ooff = 0;
	tc_epoll_out(w, c, false);
	return true;
}

/*
 * One message from @c: find the attempt by id. It must be a TCP attempt
 * sent on this very connection (entry and generation), whatever order
 * the server answers in.
 */
static void tc_frame(struct worker *w, struct tconn *c, const uint8_t *buf,
		     size_t len, uint64_t now)
{
	uint16_t id = (uint16_t)((buf[0] << 8) | buf[1]);
	uint32_t v = w->txmap[id];
	struct server *sv;
	struct slot *s;
	int which;

	if (!v) {
		STAT_INC(w, stray);
		return;
	}
	s = &w->slots[v - 1];
	if (s->ntx > 0 && s->txid[0] == id)
		which = 0;
	else if (s->ntx > 1 && s->txid[1] == id)
		which = 1;
	else {
		STAT_INC(w, stray);
		return;
	}
	if (!(s->tcp & (1u << which)) || s->conn[which] != tc_index(w, c) ||
	    s->cgen[which] != c->gen) {
		STAT_INC(w, bogus);	/* our id, but not asked on this connection */
		TRACE_EVENT(TR_BOGUS, c->srv);
		return;
	}
	c->answered++;
	c->timeouts = 0;
	c->last_ns = now;
	att_unpipe(w, s, which);
	sv = &g_srv.s[c->srv];
	if (READ_ONCE(sv->tcp_fails))
		WRITE_ONCE(sv->tcp_fails, 0u);
	if (READ_ONCE(sv->tcp_off_ms))
		WRITE_ONCE(sv->tcp_off_ms, 0u);
	reply_common(w, s, which, buf, len, now, true);
}

/*
 * Read what @c received and hand every complete message to tc_frame().
 * Closes the connection on end of stream, an error, or a length that no
 * DNS message has (the stream can no longer be trusted).
 */
static void tc_read(struct worker *w, struct tconn *c, uint64_t now)
{
	for (int round = 0; round < TCP_READS; round++) {
		uint32_t off = 0, need = 2;
		ssize_t n;

		if (c->ilen >= 2)
			need = 2 + ((uint32_t)c->ibuf[0] << 8 | c->ibuf[1]);
		if (need > c->icap) {
			/* one message of up to 65535 bytes, plus the slack */
			uint8_t *nb = xrealloc(c->ibuf, (size_t)need + WIRE_BUF);

			memset(nb + c->icap, 0, (size_t)need + WIRE_BUF - c->icap);
			c->ibuf = nb;
			c->icap = need;
		}
		n = recv(c->fd, c->ibuf + c->ilen, c->icap - c->ilen, MSG_DONTWAIT);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return;
			tc_close(w, c, !c->answered, errno == ECONNRESET, now);
			return;
		}
		if (n == 0) {
			/* the server closed it (idle, or a limit per connection) */
			tc_close(w, c, !c->answered && c->inflight, true, now);
			return;
		}
		c->ilen += (uint32_t)n;
		while (c->ilen - off >= 2) {
			uint32_t mlen = (uint32_t)c->ibuf[off] << 8 | c->ibuf[off + 1];

			if (mlen < DNS_HDR_LEN) {
				STAT_INC(w, bogus);
				tc_close(w, c, !c->answered, false, now);
				return;
			}
			if (c->ilen - off - 2 < mlen)
				break;
			tc_frame(w, c, c->ibuf + off + 2, mlen, now);
			off += 2 + mlen;
		}
		if (off) {
			memmove(c->ibuf, c->ibuf + off, c->ilen - off);
			c->ilen -= off;
		}
	}
}

/* Handle what the TCP connections report; epoll_wait() does not wait. */
static void tc_events(struct worker *w, uint64_t now)
{
	struct epoll_event ev[64];
	int n = epoll_wait(w->ep, ev, 64, 0);

	for (int i = 0; i < n; i++) {
		uint32_t ci = ev[i].data.u32 - 1, e = ev[i].events;
		struct tconn *c;

		if (ci >= TCP_CONN_MAX)
			continue;
		c = &w->tc[ci];
		if (c->state == TC_FREE)
			continue;	/* closed after epoll_wait() returned */
		if (c->state == TC_CONNECTING) {
			int err = 0;
			socklen_t el = sizeof(err);

			if (!(e & (EPOLLOUT | EPOLLERR | EPOLLHUP)))
				continue;
			if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el) || err ||
			    (e & EPOLLERR)) {
				tc_close(w, c, true, false, now);
				continue;
			}
			c->state = TC_OPEN;
			c->last_ns = now;
			if (!tc_flush(w, c, now))
				continue;
		}
		if (e & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) {
			tc_read(w, c, now);
			if (c->state == TC_FREE)
				continue;
		}
		if ((e & EPOLLOUT) && c->ooff < c->olen)
			tc_flush(w, c, now);
	}
}

/* Send what send_pending() queued on the connections. */
static void tc_flush_dirty(struct worker *w, uint64_t now)
{
	for (uint32_t i = 0; i < w->ndirty; i++) {
		struct tconn *c = &w->tc[w->dirty[i]];

		if (!c->dirty)
			continue;	/* closed meanwhile */
		c->dirty = false;
		if (c->state == TC_OPEN)
			tc_flush(w, c, now);	/* else on EPOLLOUT, once connected */
	}
	w->ndirty = 0;
}

/*
 * Every 250 ms: give up connects that take too long; close connections
 * whose last few queries all timed out (3 when it never answered at all:
 * a server that accepts TCP and then says nothing, which counts towards
 * TCP off; 8 after answers: a stuck stream, reconnect); close idle ones.
 */
static void tc_housekeep(struct worker *w, uint64_t now)
{
	if (!w->ntc || now - w->tc_scan < 250 * NSEC_PER_MSEC)
		return;
	w->tc_scan = now;
	for (uint32_t i = 0; i < TCP_CONN_MAX; i++) {
		struct tconn *c = &w->tc[i];

		if (c->state == TC_FREE)
			continue;
		if (c->state == TC_CONNECTING && now - c->opened_ns > TCP_CONNECT_NS)
			tc_close(w, c, true, false, now);
		else if (c->timeouts >= (c->answered ? 8 : 3))
			tc_close(w, c, !c->answered, false, now);
		else if (!c->inflight && c->ooff == c->olen &&
			 now - c->last_ns > TCP_IDLE_NS)
			tc_close(w, c, false, false, now);
	}
}

/* Worker exit: the slots are free already, nothing is in flight. */
static void tc_close_all(struct worker *w)
{
	uint64_t now = now_ns();

	for (uint32_t i = 0; i < TCP_CONN_MAX; i++)
		if (w->tc[i].state != TC_FREE)
			tc_close(w, &w->tc[i], false, false, now);
}

/*
 * tcp_send() - queue attempt 0 of @s (its txid and server are set) on @c.
 *
 * The query is in the connection's buffer, the slot is armed: from here
 * on it is an attempt in flight like a datagram. tc_flush_dirty() sends
 * the buffer after this round of send_pending().
 */
static void tcp_send(struct worker *w, struct tconn *c, struct slot *s,
		     uint64_t now)
{
	const struct engine_cfg *cfg = w->e->cfg;
	const struct server *sv = &g_srv.s[s->srv[0]];
	uint32_t ci = tc_index(w, c);
	uint64_t rto;
	size_t plen;

	if (c->olen + 2 + DNS_QUERY_MAX > TCP_OBUF) {
		memmove(c->obuf, c->obuf + c->ooff, c->olen - c->ooff);
		c->olen -= c->ooff;
		c->ooff = 0;
	}
	plen = dns_build_query(c->obuf + c->olen + 2, s->txid[0], s->t.qname,
			       s->t.qlen, s->t.qtype,
			       sv->kind == SRV_RECURSIVE && !cfg->no_rd,
			       cfg->edns && !(s->t.flags & TASK_F_NOEDNS));
	DBG_ASSERT(plen <= DNS_QUERY_MAX);
	c->obuf[c->olen] = (uint8_t)(plen >> 8);
	c->obuf[c->olen + 1] = (uint8_t)plen;
	c->olen += (uint32_t)(2 + plen);
	c->inflight++;
	c->nsent++;
	c->last_ns = now;
	if (!c->dirty) {
		/* each entry once per send round: it cannot close in between */
		DBG_ASSERT(w->ndirty < TCP_CONN_MAX);
		c->dirty = true;
		w->dirty[w->ndirty++] = (uint16_t)ci;
	}
	s->tcp |= 1u;
	s->tcpc |= 1u;
	s->conn[0] = (uint16_t)ci;
	s->cgen[0] = c->gen;
	/* behind the handshake and the other queries of the pipeline */
	rto = srv_rto_ns(sv, cfg->timeout_ms, cfg->min_rto_ms, cfg->max_rto_ms) * 2;
	if (s->sends >= 2)
		rto *= 2;
	rto = MAX(rto, TCP_RTO_MIN_NS);
	rto = MIN(rto, (uint64_t)MAX(cfg->max_rto_ms, 2000u) * NSEC_PER_MSEC);
	s->sent_ns[0] = now;
	s->sends++;
	EV(w, &s->t, "send #%u to %s over TCP%s, timeout %llu ms", s->sends,
	   srv_label(s->srv[0]), c->state == TC_CONNECTING ? " (connecting)" : "",
	   (unsigned long long)(rto / NSEC_PER_MSEC));
	SCNT_INC(w->sc, s->srv[0], sent);
	STAT_INC(w, sent);
	STAT_INC(w, tcpsent);
	slot_arm(w, s, now + rto);
}

/* ---------------------------------------------------------------------- */
/* Send path                                                              */
/* ---------------------------------------------------------------------- */

/*
 * pick_server() - server and transport for the next attempt of @s.
 * @wait_ns:  out: shortest wait when nothing can be sent now
 * @all_sick: out: every server of the set is sick
 * @tcp:      out: the connection to queue the query on, NULL for UDP
 *
 * Balancing within the set: rotate through the servers that are not sick
 * and answer at least half as often as the best of the set (their health,
 * kept by the controller; one left out drifts back in and is measured
 * again). The server that failed the last attempt is skipped whenever
 * another one qualifies, even when that one has to be waited for: a retry
 * to the server that just did not answer mostly fails again, and with
 * per-server rate limits the failing server is often the only one with a
 * token left (it was a retry magnet). Every per-server limiter is
 * respected.
 *
 * Transport: a server that limits UDP (tcp_mode) is asked over this
 * worker's pipelined connection to it; after TC=1 the next attempt goes
 * to the same server over TCP (want_tcp); the EDNS fallback after FORMERR
 * goes to the same server the same way as the attempt that got it.
 *
 * Return: server index, or -1 with *wait_ns set.
 */
static int pick_server(struct worker *w, struct slot *s, uint64_t now,
		       uint64_t *wait_ns, bool *all_sick, struct tconn **tcp)
{
	const struct srvset *set = &g_srv.sets[s->t.srvset];
	uint32_t n = set->n, last = UINT32_MAX, best = 0, band, members = 0,
		 others = 0;
	uint64_t lw = UINT64_MAX;

	*all_sick = false;
	*tcp = NULL;
	if (s->formerr || s->want_tcp) {
		uint32_t idx = s->srv[0];
		struct server *sv = &g_srv.s[idx];
		bool use_tcp = tcp_usable(w, sv, now) &&
			       (s->want_tcp || (s->ntx && (s->tcp & 1u)));
		struct tconn *c = NULL;
		uint64_t wt;

		if (use_tcp) {
			bool fail;

			c = tc_get(w, idx, now, &fail);
			if (!c && !fail) {
				/* pipeline full: its answers make room */
				*wait_ns = MIN(*wait_ns, 5 * NSEC_PER_MSEC);
				return -1;
			}
		}
		if (s->want_tcp && !c) {
			/* TCP is off for this server, or no connection: UDP */
			s->want_tcp = 0;
			if (!s->formerr)
				goto rotate;
		}
		wt = gcra_take(&sv->lim, now);
		if (wt) {
			*wait_ns = MIN(*wait_ns, wt);
			return -1;
		}
		*tcp = c;
		return (int)idx;	/* send_pending() clears the flags */
	}
rotate:
	if (n > 1 && s->ntx)
		last = s->srv[0];
	for (uint32_t k = 0; k < n; k++) {
		const struct server *sv = &g_srv.s[set->idx[k]];

		if (!srv_sick(sv, now))
			best = MAX(best, (uint32_t)READ_ONCE(sv->health));
	}
	band = best / 2;
	for (uint32_t k = 0; k < n; k++) {
		const struct server *sv = &g_srv.s[set->idx[k]];

		if (srv_sick(sv, now) || READ_ONCE(sv->health) < band)
			continue;
		members++;
		others += set->idx[k] != last;
	}
	if (members) {
		bool skip_last = others > 0;

		for (uint32_t k = 0; k < n; k++) {
			uint32_t pos = (s->rr + k) % n, idx = set->idx[pos];
			struct server *sv = &g_srv.s[idx];
			struct tconn *c = NULL;
			uint64_t wt;

			if (srv_sick(sv, now) || READ_ONCE(sv->health) < band)
				continue;
			if (skip_last && idx == last)
				continue;
			if (READ_ONCE(sv->tcp_mode) && tcp_usable(w, sv, now)) {
				bool fail;

				/* no connection opened for a token we do not get */
				wt = gcra_peek(&sv->lim, now);
				if (wt) {
					lw = MIN(lw, wt);
					continue;
				}
				c = tc_get(w, idx, now, &fail);
				if (!c && !fail) {
					lw = MIN(lw, 5 * NSEC_PER_MSEC);
					continue;
				}
				/* no connection to be had: UDP this once */
			}
			wt = gcra_take(&sv->lim, now);
			if (wt) {
				lw = MIN(lw, wt);
				continue;
			}
			s->rr = pos + 1;
			*tcp = c;
			return (int)idx;
		}
		*wait_ns = MIN(*wait_ns, lw);
		return -1;
	}
	/* every server of the set is sick */
	*all_sick = true;
	if (is_auth_task(s) && !(s->t.flags & TASK_F_FALLBACK))
		return -1;	/* the caller falls back instead of waiting */
	for (uint32_t k = 0; k < n; k++) {
		uint32_t pos = (s->rr + k) % n, idx = set->idx[pos];
		uint64_t wt = gcra_take(&g_srv.s[idx].lim, now);

		if (wt) {
			lw = MIN(lw, wt);
			continue;
		}
		s->rr = pos + 1;
		return (int)idx;
	}
	*wait_ns = MIN(*wait_ns, lw);
	return -1;
}

/*
 * Build and send up to BATCH datagrams from the pending list.
 *
 * Return: ns until the next send could succeed (0 = call again soon,
 * UINT64_MAX = nothing pending).
 */
static uint64_t send_pending(struct worker *w, uint64_t now)
{
	const struct engine_cfg *cfg = w->e->cfg;
	struct list_head *pos, *nxt;
	uint64_t wait = UINT64_MAX;
	int nb = 0, nt = 0, scanned = 0;

	if (list_empty(&w->pending))
		return UINT64_MAX;
	for (pos = w->pending.next; pos != &w->pending && nb < BATCH &&
	     scanned < SCAN_PENDING; pos = nxt, scanned++) {
		struct slot *s = list_entry(pos, struct slot, node);
		struct tconn *c;
		uint64_t gw;
		bool all_sick;
		int idx;

		nxt = pos->next;
		/*
		 * The global ceiling is only looked at here and taken once a
		 * server is picked: taken first, every slot that then waited
		 * for its own server's limiter spent a global token for nothing,
		 * and the run sent far below --rate.
		 */
		gw = gcra_peek(&w->e->global, now);
		if (gw) {
			wait = MIN(wait, gw);
			break;
		}
		idx = pick_server(w, s, now, &wait, &all_sick, &c);
		if (idx < 0) {
			/* every authoritative server of the zone is down */
			if (all_sick && is_auth_task(s) &&
			    !(s->t.flags & TASK_F_FALLBACK)) {
				fallback_recursive(w, s);
				continue;
			}
			/*
			 * Its servers are rate-limited (or sick): to the back of
			 * the line. Left in place, such slots filled the first
			 * SCAN_PENDING positions and the tasks behind them, for
			 * other servers, were never looked at: a few slow servers
			 * held back a whole worker.
			 */
			list_del_init(&s->node);
			list_add_tail(&s->node, &w->pending);
			continue;
		}
		gw = gcra_take(&w->e->global, now);
		if (gw) {
			/* another worker took the last global token meanwhile */
			gcra_untake(&g_srv.s[idx].lim);
			wait = MIN(wait, gw);
			break;
		}
		s->formerr = 0;
		s->want_tcp = 0;
		/* rotate txids: keep the latest as "previous" */
		if (s->ntx == 2)
			att_release(w, s, 1);
		if (s->ntx >= 1) {
			att_shift(s);
			s->ntx = 2;
		} else {
			s->ntx = 1;
		}
		s->txid[0] = txid_alloc(w, slot_index(w, s));
		s->srv[0] = (uint32_t)idx;
		if (c) {
			tcp_send(w, c, s, now);	/* armed: off the pending list */
			nt++;
			continue;
		}
		{
			const struct server *sv = &g_srv.s[idx];
			bool edns = cfg->edns && !(s->t.flags & TASK_F_NOEDNS);
			size_t plen = dns_build_query(w->txb[nb], s->txid[0],
						      s->t.qname, s->t.qlen,
						      s->t.qtype,
						      sv->kind == SRV_RECURSIVE &&
						      !cfg->no_rd,
						      edns);

			w->txv[nb].iov_base = w->txb[nb];
			w->txv[nb].iov_len = plen;
			w->txm[nb].msg_hdr.msg_name = (void *)&sv->sa;
			w->txm[nb].msg_hdr.msg_namelen = sizeof(sv->sa);
		}
		w->txs[nb++] = s;
	}
	if (nt)
		tc_flush_dirty(w, now);
	if (!nb)
		return nt && !list_empty(&w->pending) ? 0 : wait;

	int done = 0;

	while (done < nb) {
		TRACE_BEGIN(tr_send);
		int r = sendmmsg(w->fd, w->txm + done, (unsigned)(nb - done), 0);

		TRACE_END(tr_send, TR_SEND, r > 0 ? r : 0);

		if (r > 0) {
			uint64_t t = now_ns();

			for (int i = done; i < done + r; i++) {
				struct slot *s = w->txs[i];
				const struct server *sv = &g_srv.s[s->srv[0]];
				uint64_t rto = srv_rto_ns(sv, cfg->timeout_ms,
							  cfg->min_rto_ms,
							  cfg->max_rto_ms);

				if (s->sends >= 2)	/* back off on repeated loss */
					rto = MIN(rto * 2, (uint64_t)cfg->max_rto_ms *
						  NSEC_PER_MSEC);
				s->sent_ns[0] = t;
				s->sends++;
				EV(w, &s->t, "send #%u to %s, timeout %llu ms", s->sends,
				   srv_label(s->srv[0]),
				   (unsigned long long)(rto / NSEC_PER_MSEC));
				SCNT_INC(w->sc, s->srv[0], sent);
				STAT_INC(w, sent);
				slot_arm(w, s, t + rto);
			}
			done += r;
			continue;
		}
		if (errno == EINTR)
			continue;
		/* roll back the txid of every datagram that did not leave */
		bool transient = errno == EAGAIN || errno == ENOBUFS ||
#if EWOULDBLOCK != EAGAIN
				 errno == EWOULDBLOCK ||
#endif
				 errno == ENOMEM;
		int err = errno;
		uint32_t fail_srv = w->txs[done]->srv[0];

		for (int i = done; i < nb; i++) {
			struct slot *s = w->txs[i];

			att_release(w, s, 0);
			if (s->ntx == 2)
				att_unshift(s);
			s->ntx--;
		}
		if (transient) {
			w->send_blocked = true;
			return 1 * NSEC_PER_MSEC;
		}
		/*
		 * Hard error for the first unsent datagram (EPERM from a
		 * firewall, ENETUNREACH, ...): charge it as a failed attempt so
		 * the task cannot loop forever, and keep the rest pending.
		 */
		STAT_INC(w, sendfail);
		TRACE_EVENT(TR_SENDERR, err);
		{
			struct slot *s = w->txs[done];

			SCNT_INC(w->sc, fail_srv, err);
			s->sends++;
			pr_debug("worker %d: sendmmsg to %s: %s", w->id,
				 g_srv.s[fail_srv].label, strerror(err));
			slot_arm(w, s, now_ns() + 100 * NSEC_PER_MSEC);
		}
		return 0;
	}
	return list_empty(&w->pending) ? UINT64_MAX : 0;
}

/* ---------------------------------------------------------------------- */
/* Timers                                                                 */
/* ---------------------------------------------------------------------- */

static void expire(struct worker *w, uint64_t now)
{
	uint64_t now_tick = ns_to_tick(now), steps;

	if (now_tick < w->tick)
		return;
	steps = now_tick - w->tick + 1;
	if (steps > WHEEL_SIZE)
		steps = WHEEL_SIZE;
	for (uint64_t k = 0; k < steps; k++) {
		struct list_head *b = &w->wheel[(w->tick + k) & WHEEL_MASK];

		while (!list_empty(b)) {
			struct slot *s = list_first_entry(b, struct slot, node);

			if (s->deadline > now_tick)
				break;	/* list is in insertion order per tick */
			STAT_INC(w, timeouts);
			EV(w, &s->t, "timeout of send #%u to %s%s", s->sends,
			   srv_label(s->srv[0]), s->tcp & 1u ? " over TCP" : "");
			SCNT_INC(w->sc, s->srv[0], to);
			TRACE_EVENT(TR_TIMEOUT, s->srv[0]);
			if (s->tcpc & 1u) {
				/* a late answer still counts, but makes no room */
				struct tconn *c = &w->tc[s->conn[0]];

				if (c->gen == s->cgen[0] && c->timeouts < UINT16_MAX)
					c->timeouts++;
				att_unpipe(w, s, 0);
			}
			attempt_failed(w, s, s->bogus ? "bogus" : "timeout");
		}
	}
	w->tick = now_tick;
}

/* Milliseconds until the next armed timer (scans at most 64 ticks). */
static int next_timer_ms(struct worker *w, uint64_t now)
{
	uint64_t now_tick = ns_to_tick(now);

	if (!w->inflight)
		return -1;
	for (uint64_t k = 0; k < 64; k++)
		if (!list_empty(&w->wheel[(now_tick + k) & WHEEL_MASK]))
			return (int)k;
	return 64;
}

/* ---------------------------------------------------------------------- */
/* Worker thread                                                          */
/* ---------------------------------------------------------------------- */

static void refill(struct worker *w)
{
	struct engine *e = w->e;
	size_t n, budget = REFILL_MAX;
	bool took = false;

	if (stop_level() >= 1)
		return;
	/*
	 * Back-pressure for the TCP fallback: a resolver that answers TC=1
	 * (or SOA-less NODATA) to everything turns every UDP slot into a TCP
	 * job at UDP speed, while two TCP threads ask one query per
	 * connection. Without a bound the queue grew by ~370 bytes per task,
	 * up to the whole checkpoint window (2^20 units, ~400 MB).
	 */
	w->tcp_throttled = __atomic_load_n(&e->tq.backlog, __ATOMIC_RELAXED) >=
			   (uint32_t)MIN(e->nt * TCP_BACKLOG, TCP_BACKLOG_MAX);
	if (w->tcp_throttled)
		return;
	/*
	 * Bounded: tasks that need no slot (NX cut) could otherwise keep this
	 * loop going for as long as the producer refills the ring, while
	 * replies wait in the socket and timers do not fire.
	 */
	while (budget) {
		struct task *t = spsc_peek(&w->in, MIN(budget, (size_t)64), &n);
		size_t used = 0;

		if (!n)
			break;
		while (used < n) {
			struct slot *s;

			if (unlikely(g_ev.f) && ev_pick(&t[used]))
				t[used].flags |= TASK_F_EVLOG;	/* our slot of the ring */
			if (unlikely(t[used].flags & TASK_F_NXCUT) && e->sink->skipped) {
				/* known NXDOMAIN: no slot, no query, done */
				STAT_INC(w, tasks);
				STAT_INC(w, nxcut);
				STAT_INC(w, done);
				TRACE_EVENT(TR_NXCUT, 0);
				EV(w, &t[used], "nx-cut: its /24 is NXDOMAIN, not asked");
				e->sink->skipped(e->sink, &w->em, &t[used++]);
				continue;
			}
			if (unlikely(t[used].flags & TASK_F_LAMECUT)) {
				/* no working server: lost as "lame", no query */
				STAT_INC(w, tasks);
				STAT_INC(w, lamecut);
				STAT_INC(w, done);
				TRACE_EVENT(TR_NXCUT, 1);
				EV(w, &t[used], "lame-cut: its /24 has no working server, "
				   "lost without a query");
				e->sink->lost(e->sink, &w->em, &t[used++], "lame");
				continue;
			}
			if (list_empty(&w->free))
				break;
			s = list_first_entry(&w->free, struct slot, node);
			prefetch(t + used + 1);
			list_del_init(&s->node);
			s->t = t[used++];
			s->ntx = 0;
			s->sends = 0;
			s->nsf = 0;
			s->formerr = 0;
			s->bogus = 0;
			s->tcp = 0;
			s->tcpc = 0;
			s->want_tcp = 0;
			s->rr = home_rr(&s->t, &w->rng);
			s->born_ns = now_ns();
			s->state = SL_FREE;
			slot_pend(w, s, false);
			WRITE_ONCE(w->setq[s->t.srvset], w->setq[s->t.srvset] + 1);
			STAT_INC(w, tasks);
			if (s->t.flags & TASK_F_NXAUDIT)
				STAT_INC(w, nxaudit);
			if (s->t.flags & TASK_F_LAMEAUDIT)
				STAT_INC(w, lameaudit);
			EV(w, &s->t, "taken: server set %u%s%s", s->t.srvset,
			   s->t.flags & TASK_F_NXAUDIT ? ", nx-audit" : "",
			   s->t.flags & TASK_F_LAMEAUDIT ? ", lame-audit" : "");
		}
		if (used) {
			spsc_release(&w->in, used);
			took = true;
			budget -= used;
		}
		if (used < n)
			break;		/* no free slot for the next task */
	}
	if (took)
		ec_notify(&e->space_ec);
}

#ifdef DNSFAST_DEBUG
/* Every slot is on exactly one list and the counters match the lists. */
static void check_invariants(struct worker *w)
{
	uint32_t nfree = 0, npend = 0, nwheel = 0;
	struct list_head *p;

	for (p = w->free.next; p != &w->free; p = p->next)
		nfree++;
	for (p = w->pending.next; p != &w->pending; p = p->next) {
		DBG_ASSERT(list_entry(p, struct slot, node)->state == SL_PENDING);
		npend++;
	}
	for (uint32_t b = 0; b < WHEEL_SIZE; b++)
		for (p = w->wheel[b].next; p != &w->wheel[b]; p = p->next) {
			struct slot *s = list_entry(p, struct slot, node);

			DBG_ASSERT(s->state == SL_INFLIGHT);
			DBG_ASSERT((s->deadline & WHEEL_MASK) == b);
			for (int i = 0; i < s->ntx; i++)
				DBG_ASSERT(w->txmap[s->txid[i]] == slot_index(w, s) + 1);
			nwheel++;
		}
	DBG_ASSERT(npend == w->npending);
	DBG_ASSERT(nwheel == w->inflight);
	DBG_ASSERT(nfree + npend + nwheel == w->nslots);
	/* every pipeline place is held by exactly one live TCP attempt */
	{
		uint32_t used = 0;

		for (uint32_t i = 0; i < TCP_CONN_MAX; i++) {
			const struct tconn *c = &w->tc[i];
			uint32_t held = 0;

			if (c->state == TC_FREE) {
				DBG_ASSERT(c->fd == -1 && !c->inflight);
				continue;
			}
			used++;
			DBG_ASSERT(w->tcx[c->srv] == i + 1);
			for (uint32_t k = 0; k < w->nslots; k++) {
				const struct slot *s = &w->slots[k];

				if (s->state == SL_FREE)
					continue;
				for (int a = 0; a < s->ntx; a++)
					if ((s->tcpc & (1u << a)) && s->conn[a] == i &&
					    s->cgen[a] == c->gen)
						held++;
			}
			DBG_ASSERT(held == c->inflight);
		}
		DBG_ASSERT(used == w->ntc);
		for (uint32_t k = 0; k < w->nslots; k++) {
			const struct slot *s = &w->slots[k];

			DBG_ASSERT(!(s->tcp >> s->ntx) && !(s->tcpc >> s->ntx));
			DBG_ASSERT((s->tcpc & ~s->tcp) == 0);
		}
	}
}
#endif

/* Drain mode / hard stop: report everything still owned as lost. */
static void abandon_all(struct worker *w)
{
	for (uint32_t i = 0; i < w->nslots; i++) {
		struct slot *s = &w->slots[i];

		if (s->state != SL_FREE)
			slot_free(w, s);	/* not emitted: checkpoint redoes it */
	}
}

/*
 * The controller asks which slot holds unit probe_unit (the checkpoint's
 * low watermark when it stops moving): every worker scans its own slots
 * once per probe_seq and publishes the answer with a release store.
 */
static void probe_answer(struct worker *w)
{
	struct engine *e = w->e;
	uint32_t seq = __atomic_load_n(&e->probe_seq, __ATOMIC_ACQUIRE);
	uint64_t unit = __atomic_load_n(&e->probe_unit, __ATOMIC_RELAXED);
	struct probe_res *r = &w->probe;

	r->found = false;
	for (uint32_t i = 0; i < w->nslots; i++) {
		const struct slot *s = &w->slots[i];

		if (s->state == SL_FREE || s->t.unit != unit)
			continue;
		r->found = true;
		r->state = s->state;
		r->sends = s->sends;
		r->srv = s->ntx ? s->srv[0] : UINT32_MAX;
		r->tcp = s->ntx && (s->tcp & 1u);
		r->age_ns = now_ns() - s->born_ns;
		r->t = s->t;
		break;
	}
	__atomic_store_n(&w->probe_ack, seq, __ATOMIC_RELEASE);
}

static void *worker_main(void *arg)
{
	struct worker *w = arg;
	struct engine *e = w->e;
	struct pollfd pfd[2] = { { .fd = w->fd }, { .fd = w->ep, .events = POLLIN } };
	uint64_t drain_deadline = 0;
	bool rx_hot = false;
	DBG_ONLY(uint64_t loops = 0;)

	TRACE_THREAD("worker-%d [%s]", w->id, e->cfg->phase);
	w->tick = ns_to_tick(now_ns());
	for (;;) {
		uint64_t now = now_ns(), wait;
		int timeout, lvl = stop_level();

		DBG_ONLY(if ((++loops & 1023) == 0) check_invariants(w);)
		if (unlikely(__atomic_load_n(&e->probe_seq, __ATOMIC_ACQUIRE) !=
			     w->probe_ack))
			probe_answer(w);

		if (lvl >= 2)
			break;
		if (lvl == 1 && !drain_deadline)
			drain_deadline = now + 3 * NSEC_PER_SEC;
		if (drain_deadline && now > drain_deadline)
			break;

		{
			TRACE_BEGIN(tr_refill);
			uint32_t before __unused = w->npending;

			refill(w);
			TRACE_END(tr_refill, TR_REFILL, w->npending - before);
		}
		if (!w->inflight)
			w->tick = ns_to_tick(now);	/* wheel was idle */
		wait = send_pending(w, now);

		if (!w->inflight && !w->npending) {
			uint32_t key;
			bool have;

			if (lvl >= 1)
				break;
			emitter_flush(&w->em);
			key = ec_prepare(&w->in_ec);
			have = spsc_count(&w->in) != 0;
			if (have && !w->tcp_throttled) {
				ec_cancel(&w->in_ec);
				continue;
			}
			if (!have && __atomic_load_n(&e->src_done, __ATOMIC_ACQUIRE)) {
				ec_cancel(&w->in_ec);
				if (!spsc_count(&w->in))
					break;
				continue;
			}
			{
				/* throttled by the TCP queue: poll it, never spin */
				TRACE_BEGIN(tr_idle);
				ec_wait(&w->in_ec, key, w->tcp_throttled ? 5 : 100);
				TRACE_END(tr_idle, TR_IDLE, 0);
			}
			continue;
		}

		if (wait == 0)
			timeout = 0;
		else {
			int tm = next_timer_ms(w, now);

			timeout = tm < 0 ? 50 : tm;
			if (wait != UINT64_MAX)
				timeout = MIN(timeout, (int)((wait + NSEC_PER_MSEC - 1) /
							     NSEC_PER_MSEC));
		}
		pfd[0].events = POLLIN | (w->send_blocked ? POLLOUT : 0);
		pfd[1].revents = 0;
		/*
		 * Replies arrived in the last pass: read again right away and
		 * skip the poll(2), it would return at once anyway. One empty
		 * recvmmsg() turns polling back on, so this never spins. The
		 * TCP connections (an epoll set, polled as the second fd) are
		 * then looked at without waiting.
		 */
		if (rx_hot && !w->send_blocked) {
			TRACE_EVENT(TR_POLL, 0);
			if (w->ntc)
				pfd[1].revents = POLLIN;
		} else {
			TRACE_BEGIN(tr_poll);
			int pr = poll(pfd, w->ntc ? 2 : 1, timeout);

			TRACE_END(tr_poll, TR_POLL, timeout);
			if (pr > 0) {
				if (pfd[0].revents & POLLOUT)
					w->send_blocked = false;
			} else {
				w->send_blocked = false;
				pfd[1].revents = 0;
			}
		}
		rx_hot = recv_all(w) > 0;
		if (pfd[1].revents & POLLIN)
			tc_events(w, now_ns());
		{
			TRACE_BEGIN(tr_exp);
			uint64_t to_before __unused = w->st.timeouts;

			expire(w, now_ns());
			TRACE_END(tr_exp, TR_EXPIRE, w->st.timeouts - to_before);
		}
		tc_housekeep(w, now_ns());
		/* batched writer wake-ups, not one per record */
		emitter_flush_lazy(&w->em, now_ns());
	}
	abandon_all(w);
	tc_close_all(w);
	emitter_flush(&w->em);
	DBG_ONLY(check_invariants(w);)
	TRACE_THREAD_END();
	__atomic_store_n(&w->exited, true, __ATOMIC_RELEASE);
	return NULL;
}

/* ---------------------------------------------------------------------- */
/* TCP fallback thread (RFC 7766, one query per connection)               */
/* ---------------------------------------------------------------------- */

/*
 * Soft stop (one SIGINT/SIGTERM): the workers finish what is in flight for
 * 3 s, then give up. The TCP threads used to drain their whole queue
 * instead, up to 8192 jobs of up to 7 x 4 s: a 0.0.0.0/0 sweep took over
 * 2 minutes to stop. They now get the same deadline, set by whichever
 * thread first sees the stop (a compare-and-swap: the controller may be
 * waiting in pthread_join() by then); past it they act as on a hard stop
 * (drop the job unanswered and unemitted, so --resume asks it again).
 */
static uint64_t g_drain_until;	/* atomic; 0: no soft stop seen in this run */

static bool tcp_must_stop(void)
{
	int lvl = stop_level();
	uint64_t until, now;

	if (lvl >= 2)
		return true;
	if (lvl < 1)
		return false;
	now = now_ns();
	until = __atomic_load_n(&g_drain_until, __ATOMIC_RELAXED);
	if (!until) {
		uint64_t none = 0;

		__atomic_compare_exchange_n(&g_drain_until, &none,
					    now + 3 * NSEC_PER_SEC, false,
					    __ATOMIC_RELAXED, __ATOMIC_RELAXED);
		until = __atomic_load_n(&g_drain_until, __ATOMIC_RELAXED);
	}
	return now > until;
}

static int io_wait(int fd, short ev, uint64_t deadline)
{
	for (;;) {
		struct pollfd p = { .fd = fd, .events = ev };
		uint64_t now = now_ns();
		int r;

		if (now >= deadline || tcp_must_stop())
			return -1;
		r = poll(&p, 1, (int)MIN((deadline - now) / NSEC_PER_MSEC + 1, 200));
		if (r > 0)
			return 0;
		if (r < 0 && errno != EINTR)
			return -1;
	}
}

static int tcp_xfer(int fd, const uint8_t *q, size_t ql, uint8_t *rx,
		    size_t *rl, uint64_t deadline)
{
	uint8_t hdr[2] = { (uint8_t)(ql >> 8), (uint8_t)ql };
	struct iovec iov[2] = { { hdr, 2 }, { (void *)q, ql } };
	size_t want, got = 0;
	ssize_t r;

	if (io_wait(fd, POLLOUT, deadline))
		return -1;
	r = writev(fd, iov, 2);
	if (r != (ssize_t)(ql + 2))
		return -1;	/* a 300-byte write never short-writes on a fresh socket */
	want = 2;
	while (got < want) {
		if (io_wait(fd, POLLIN, deadline))
			return -1;
		r = read(fd, got < 2 ? hdr + got : rx + got - 2,
			 got < 2 ? 2 - got : want - got);
		if (r <= 0) {
			if (r < 0 && (errno == EINTR || errno == EAGAIN))
				continue;
			return -1;
		}
		got += (size_t)r;
		if (got == 2 && want == 2) {
			want = 2 + (((size_t)hdr[0] << 8) | hdr[1]);
			if (want < 2 + DNS_HDR_LEN)
				return -1;
		}
	}
	*rl = want - 2;
	return 0;
}

/**
 * nosoa_account() - learn whether a server's empty SOA-less replies are real.
 * @sv:    server that answered over TCP
 * @empty: the TCP answer was empty again
 *
 * A resolver that never puts the SOA into NODATA replies would send every
 * NODATA through the two TCP threads. After 32 answers to such re-asks of
 * which 90 % were empty again, the server is taken out of the rule. Only
 * NOERROR and NXDOMAIN count: a SERVFAIL says nothing about the SOA.
 */
static void nosoa_account(struct server *sv, bool empty)
{
	uint32_t n = __atomic_add_fetch(&sv->nosoa_tcp, 1, __ATOMIC_RELAXED);
	uint32_t e = empty ? __atomic_add_fetch(&sv->nosoa_empty, 1, __ATOMIC_RELAXED)
			   : READ_ONCE(sv->nosoa_empty);

	if (n >= 32 && (uint64_t)e * 10 >= (uint64_t)n * 9 &&
	    !__atomic_exchange_n(&sv->nosoa_off, 1, __ATOMIC_RELAXED))
		pr_info("%s: NODATA replies carry no SOA; not re-asking them over TCP",
			sv->label);
}

/**
 * tcp_one() - ask one task over TCP (a TCP thread).
 * @tt:    the thread
 * @t:     the task
 * @first: the server whose UDP reply (TC=1, or empty without SOA) sent the
 *         task here
 * @rx:    receive buffer, DNS_TCP_MAX + WIRE_BUF
 *
 * @first is asked first, and asked again when it answers empty without SOA
 * once more: the answer is in its cache, while another resolver of the set
 * would recurse for the name again (seconds for a slow zone, and a cold
 * instance's SERVFAIL). No answer, a bogus one or a failure moves on to the
 * next server of the set.
 */
static void tcp_one(struct tcp_thread *tt, struct task *t, uint32_t first,
		    uint8_t *rx)
{
	struct engine *e = tt->e;
	const struct engine_cfg *cfg = e->cfg;
	const struct srvset *set = &g_srv.sets[t->srvset];
	uint8_t q[DNS_QUERY_MAX];
	const char *why = "tcp";
	uint32_t pos = (uint32_t)rng_next(&tt->rng);
	int empty_seen = 0, nsf = 0;
	bool stay = false;

	for (uint32_t i = 0; i < set->n; i++) {
		if (set->idx[i] == first) {
			pos = i;
			break;
		}
	}
	for (int att = 0; att <= cfg->retries && !tcp_must_stop();
	     att++, pos += stay ? 0u : 1u) {
		uint32_t idx = set->idx[pos % set->n];
		struct server *sv = &g_srv.s[idx];
		uint64_t t0 = now_ns(), deadline;
		uint16_t id = (uint16_t)rng_next(&tt->rng);
		size_t ql, rl = 0;
		struct dns_msg m;
		int fd;

		stay = false;
		while (gcra_take(&sv->lim, now_ns()) && !tcp_must_stop())
			usleep(1000);
		deadline = t0 + (uint64_t)MAX(cfg->max_rto_ms, 2000u) * NSEC_PER_MSEC;
		/*
		 * OPT over TCP too (RFC 7766 section 6.2.2 allows it): 1.1.1.1
		 * answers some large sets without OPT with an empty NOERROR.
		 */
		ql = dns_build_query(q, id, t->qname, t->qlen, t->qtype,
				     sv->kind == SRV_RECURSIVE && !cfg->no_rd,
				     cfg->edns && !(t->flags & TASK_F_NOEDNS));
		fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0)
			continue;
		/*
		 * Thousands of TC=1 fallbacks leave as many TIME_WAIT sockets
		 * on ephemeral ports (10000-65535 on some systems). Without
		 * SO_REUSEADDR they keep other programs from listening on
		 * those ports for a minute.
		 */
		{
			int one = 1;

			setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		}
		WRITE_ONCE(tt->st.sent, tt->st.sent + 1);
		SCNT_INC(tt->sc, idx, sent);
		if ((connect(fd, (struct sockaddr *)&sv->sa, sizeof(sv->sa)) &&
		     errno != EINPROGRESS) ||
		    tcp_xfer(fd, q, ql, rx, &rl, deadline)) {
			close(fd);
			EVT(tt, t, "TCP attempt %d to %s: no answer", att + 1, sv->label);
			SCNT_INC(tt->sc, idx, to);
			WRITE_ONCE(tt->st.timeouts, tt->st.timeouts + 1);
			continue;
		}
		close(fd);
		if (dns_parse(&m, rx, rl) || m.id != id || !dns_reply_ok(&m) ||
		    (!dns_question_matches(&m, t->qname, t->qlen, t->qtype) &&
		     !(edns_refused(&m) && m.qdcount == 0))) {
			WRITE_ONCE(tt->st.bogus, tt->st.bogus + 1);
			continue;
		}
		SCNT_INC(tt->sc, idx, ans);
		WRITE_ONCE(tt->st.recv, tt->st.recv + 1);
		if (edns_refused(&m) && cfg->edns && !(t->flags & TASK_F_NOEDNS)) {
			/* RFC 6891 7 over TCP too: once more, same server, no OPT */
			WRITE_ONCE(tt->st.formerr, tt->st.formerr + 1);
			t->flags |= TASK_F_NOEDNS;
			att--;		/* same att: same server; the flag bounds it */
			stay = true;
			continue;
		}
		if ((t->flags & TASK_F_NOSOA) &&
		    (m.rcode == DNS_R_NOERROR || m.rcode == DNS_R_NXDOMAIN))
			nosoa_account(sv, m.rcode == DNS_R_NOERROR && m.ancount == 0);
		if (m.rcode == DNS_R_NOERROR && m.ancount == 0 && m.nscount == 0 &&
		    sv->kind == SRV_RECURSIVE && !READ_ONCE(sv->nosoa_off) &&
		    empty_seen++ < 3 && att < cfg->retries) {
			stay = true;	/* SOA-less empty answer: ask it up to 3 more times */
			continue;
		}
		if (m.rcode == DNS_R_NOERROR && m.cname_loop &&
		    !answer_has_type(&m, t->qtype)) {
			SCNT_INC(tt->sc, idx, err);
			why = "cname-loop";
			continue;
		}
		if (m.rcode == DNS_R_NOERROR || m.rcode == DNS_R_NXDOMAIN) {
			if (m.rcode == DNS_R_NXDOMAIN)
				WRITE_ONCE(tt->st.nxdomain, tt->st.nxdomain + 1);
			else
				WRITE_ONCE(tt->st.answered, tt->st.answered + 1);
			nx_audit_check(cfg, &tt->st, t, &m);
			WRITE_ONCE(tt->st.done, tt->st.done + 1);
			EVT(tt, t, "done over TCP: rcode %u, %u answers, from %s",
			    (unsigned)m.rcode, (unsigned)m.ancount, sv->label);
			e->sink->result(e->sink, &tt->em, t, &m, idx, now_ns() - t0);
			return;
		}
		SCNT_INC(tt->sc, idx, err);
		why = m.rcode == DNS_R_REFUSED ? "REFUSED" : "SERVFAIL";
		if (m.rcode != DNS_R_REFUSED && cfg->servfail_retries >= 0 &&
		    ++nsf > cfg->servfail_retries)
			break;		/* --servfail-retries, as over UDP */
	}
	/*
	 * A hard stop, or a soft one past its deadline, cut the attempts short
	 * (io_wait() gives up at once): that is not a loss. Like the UDP
	 * workers' abandon_all(), emit nothing; the unit stays open and
	 * --resume asks it again.
	 */
	if (tcp_must_stop())
		return;
	WRITE_ONCE(tt->st.lost, tt->st.lost + 1);
	WRITE_ONCE(tt->st.done, tt->st.done + 1);
	EVT(tt, t, "lost over TCP: %s", why);
	e->sink->lost(e->sink, &tt->em, t, why);
}

static void *tcp_main(void *arg)
{
	struct tcp_thread *tt = arg;
	struct engine *e = tt->e;
	uint8_t *rx = xmalloc(DNS_TCP_MAX + WIRE_BUF);

	TRACE_THREAD("tcp-%d [%s]", (int)(tt - e->tt), e->cfg->phase);
	for (;;) {
		struct tcp_job *j = NULL;

		pthread_mutex_lock(&e->tq.lock);
		while (list_empty(&e->tq.jobs) && !e->tq.closed &&
		       !tcp_must_stop()) {
			struct timespec ts;

			clock_gettime(CLOCK_REALTIME, &ts);
			ts.tv_nsec += 100 * 1000000L;
			if (ts.tv_nsec >= 1000000000L) {
				ts.tv_sec++;
				ts.tv_nsec -= 1000000000L;
			}
			pthread_cond_timedwait(&e->tq.cond, &e->tq.lock, &ts);
		}
		if (!list_empty(&e->tq.jobs)) {
			j = list_first_entry(&e->tq.jobs, struct tcp_job, node);
			list_del_init(&j->node);
		}
		pthread_mutex_unlock(&e->tq.lock);
		if (!j)
			break;		/* closed and empty, or hard stop */
		if (tcp_must_stop()) {
			free(j);
			__atomic_fetch_sub(&e->tq.backlog, 1, __ATOMIC_RELAXED);
			continue;	/* drop: not emitted, resume redoes it */
		}
		{
			TRACE_BEGIN(tr_tcp);
			__atomic_store_n(&tt->cur_unit, j->t.unit, __ATOMIC_RELAXED);
			tcp_one(tt, &j->t, j->srv, rx);
			__atomic_store_n(&tt->cur_unit, UNIT_NONE, __ATOMIC_RELAXED);
			TRACE_END(tr_tcp, TR_TCP, j->t.qtype);
		}
		emitter_flush(&tt->em);
		free(j);
		__atomic_fetch_sub(&e->tq.backlog, 1, __ATOMIC_RELAXED);
	}
	free(rx);
	TRACE_THREAD_END();
	return NULL;
}

/* ---------------------------------------------------------------------- */
/* Producer thread                                                        */
/* ---------------------------------------------------------------------- */

static void *producer_main(void *arg)
{
	struct engine *e = arg;
	int cur = 0;
	struct task tmp;
	bool have_tmp = false, end = false;

	TRACE_THREAD("producer [%s]", e->cfg->phase);
	while (!end && stop_level() == 0) {
		bool pushed = false;

		for (int k = 0; k < e->nw && !end; k++) {
			struct worker *w = &e->wk[(cur + k) % e->nw];
			size_t n, i = 0;
			struct task *slots = spsc_reserve(&w->in, 64, &n);

			while (i < n) {
				if (!have_tmp) {
					int r = e->src->next(e->src, &tmp);

					if (r <= 0) {
						if (r < 0)
							e->src_error = 1;
						end = true;
						break;
					}
					have_tmp = true;
				}
				if (e->w && tmp.unit != UNIT_NONE &&
				    writer_unit_window_full(e->w, tmp.unit))
					break;
				slots[i++] = tmp;
				have_tmp = false;
			}
			if (i) {
				uint64_t u = slots[i - 1].unit;

				spsc_commit(&w->in, i);
				TRACE_EVENT(TR_PRODUCE, i);
				ec_notify(&w->in_ec);
				WRITE_ONCE(e->produced, e->produced + i);	/* read by the controller */
				if (u != UNIT_NONE)
					WRITE_ONCE(e->unit_hi, u + 1);
				pushed = true;
			}
			if (have_tmp && e->w && tmp.unit != UNIT_NONE &&
			    writer_unit_window_full(e->w, tmp.unit))
				break;
		}
		cur = (cur + 1) % e->nw;
		if (!pushed && !end) {
			/* every ring full, or the checkpoint window is full */
			bool unit_full = e->w && have_tmp && tmp.unit != UNIT_NONE &&
					 writer_unit_window_full(e->w, tmp.unit);
			struct eventcount *ec = unit_full ? writer_space_ec(e->w)
							  : &e->space_ec;
			uint32_t key = ec_prepare(ec);
			bool ready = false;

			/* re-check after registering, or a wake-up can be missed */
			if (unit_full)
				ready = !writer_unit_window_full(e->w, tmp.unit);
			else
				for (int k = 0; k < e->nw && !ready; k++)
					ready = spsc_count(&e->wk[k].in) <= e->wk[k].in.mask;
			if (ready) {
				ec_cancel(ec);
			} else {
				TRACE_BEGIN(tr_wait);
				ec_wait(ec, key, 20);
				TRACE_END(tr_wait, TR_WAIT, unit_full);
			}
		}
	}
	TRACE_THREAD_END();
	__atomic_store_n(&e->src_done, 1, __ATOMIC_RELEASE);
	for (int i = 0; i < e->nw; i++)
		ec_notify(&e->wk[i].in_ec);
	return NULL;
}

/* ---------------------------------------------------------------------- */
/* Controller: AIMD, sick servers, progress                               */
/* ---------------------------------------------------------------------- */

static void sum_stats(struct engine *e, struct engine_stats *o)
{
	struct wstat a = { 0 };

#define ADD(f) a.f += READ_ONCE(src->f)
	for (int i = 0; i < e->nw + e->nt; i++) {
		const struct wstat *src = i < e->nw ? &e->wk[i].st
						    : &e->tt[i - e->nw].st;

		ADD(tasks); ADD(sent); ADD(recv); ADD(answered); ADD(nxdomain);
		ADD(nodata); ADD(servfail); ADD(refused); ADD(formerr);
		ADD(timeouts); ADD(retries); ADD(lost); ADD(bogus); ADD(stray);
		ADD(tcp); ADD(fallback); ADD(sendfail); ADD(slip);
		ADD(nxcut); ADD(nxaudit); ADD(nxbad); ADD(done);
		ADD(lamecut); ADD(lameaudit); ADD(lamebad); ADD(uncut);
		ADD(tcpsent); ADD(tcpopen); ADD(tcpdrop); ADD(tcpfail);
	}
#undef ADD
	o->tasks = a.tasks; o->sent = a.sent; o->recv = a.recv;
	o->answered = a.answered; o->nxdomain = a.nxdomain; o->nodata = a.nodata;
	o->servfail = a.servfail; o->refused = a.refused; o->formerr = a.formerr;
	o->timeouts = a.timeouts; o->retries = a.retries; o->lost = a.lost;
	o->bogus = a.bogus; o->stray = a.stray; o->tcp = a.tcp;
	o->fallback = a.fallback; o->sendfail = a.sendfail; o->slip = a.slip;
	o->nxcut = a.nxcut; o->nxaudit = a.nxaudit; o->nxbad = a.nxbad;
	o->done = a.done;
	o->lamecut = a.lamecut; o->lameaudit = a.lameaudit; o->lamebad = a.lamebad;
	o->uncut = a.uncut;
	o->tcpsent = a.tcpsent; o->tcpopen = a.tcpopen; o->tcpdrop = a.tcpdrop;
	o->tcpfail = a.tcpfail;
}

/*
 * Rate control per server.
 *
 * The signal is the share of attempts that timed out, but loss alone
 * cannot tell congestion (a resolver's rate limit) from loss that does not
 * depend on our rate (names whose servers never answer, a lossy path).
 * Goodput can: under a rate limit the server answers a constant number of
 * queries per second whatever we send, while independent loss makes the
 * answers fall together with the sending rate.
 *
 *   loss > base + 5 %  congestion step: set the rate just under what the
 *                      server actually answered (0.9 x goodput, never above
 *                      0.9 x what we sent). If the previous step was such
 *                      a cut and goodput fell along with the sending rate,
 *                      the loss is rate-independent: learn it as the base
 *                      and undo the cut. Not when the server sent RRL
 *                      slips (@limited: that is a limiter by definition),
 *                      and not when the answers collapsed far below the
 *                      sending rate's share: a limiter that averages over
 *                      seconds (RRL: 15 s) still punishes the burst before
 *                      the cut. Learned as "base", such a limiter kept a
 *                      server answering 3 % at the full ceiling for hours,
 *                      while the servers beside it that did answer were
 *                      cut (a /0 sweep in 2026-12).
 *   loss < base + 1 %  increase x1.1 (+1 % of the ceiling)
 *   otherwise          hold
 *
 * At the floor (rate_min) a cut changes nothing and the undo test (we sent
 * clearly less) can never pass, so a server behind a lossy path stayed
 * there for good: 15 % lost on the way to China Mobile at any rate up to
 * 1000 q/s, 50 q/s for hours in a /0 sweep (2026-12). The loss seen at the
 * floor is the server's own: it is learned as the base, and the rate grows
 * again. Not when more than half is lost there (a mostly dead server stays
 * at the floor) or the server sends RRL slips (@limited).
 *
 * The base decays by 0.5 % per step so that it is re-learned when the
 * background loss goes away. Steps need >= 1 s and >= 100 attempts.
 *
 * Separately, a server that answered nothing while at least 10 attempts
 * timed out in the last 250 ms is marked sick for 1 s, doubling up to
 * 30 s; one answer resets the backoff.
 */
static void rate_step(struct server *sv, double loss, double send_rate,
		      double ans_rate, bool limited)
{
	double nr = sv->rate;

	if (loss > sv->base_loss + 0.05 && sv->rate <= sv->rate_min &&
	    !limited && loss <= 0.5) {
		pr_debug("rate %s: loss %.1f%% at the floor of %.0f q/s: learned as "
			 "the base (was %.1f%%)", sv->label, loss * 100, sv->rate,
			 sv->base_loss * 100);
		sv->base_loss = loss;		/* the server's own loss */
		sv->last_dir = 0;
	} else if (loss > sv->base_loss + 0.05) {
		bool undo = false;

		if (sv->last_dir == -1 && sv->prev_send > 0 && sv->prev_ans > 0 &&
		    !limited) {
			double rs = send_rate / sv->prev_send;
			double ra = ans_rate / sv->prev_ans;

			/*
			 * we sent clearly less and got proportionally fewer
			 * answers - not a collapse to far fewer than that
			 */
			undo = rs < 0.95 && ra < rs + 0.1 && ra >= rs * 0.5;
		}
		if (undo) {
			sv->base_loss = loss;		/* rate-independent loss */
			nr = sv->prev_rate;
			sv->last_dir = 0;
		} else {
			double cur = isinf(sv->rate) ? send_rate : MIN(sv->rate, send_rate);

			sv->prev_loss = loss;
			sv->prev_rate = sv->rate;
			sv->prev_send = send_rate;
			sv->prev_ans = ans_rate;
			nr = MIN(cur, ans_rate) * 0.9;
			sv->last_dir = -1;
		}
	} else if (loss < sv->base_loss + 0.01) {
		if (!isinf(sv->rate))
			nr = sv->rate * 1.1 +
			     (isinf(sv->rate_max) ? 50.0 : sv->rate_max * 0.01);
		sv->last_dir = 1;
	} else {
		sv->last_dir = 0;
	}
	sv->base_loss = MAX(0.0, sv->base_loss - 0.005);
	if (!isinf(nr)) {
		nr = MAX(nr, sv->rate_min);
		if (!isinf(sv->rate_max))
			nr = MIN(nr, sv->rate_max);
		else if (nr > 1e6)
			nr = INFINITY;		/* back to unlimited */
	}
	if (nr != sv->rate) {
		TRACE_EVENT(TR_RATE, isinf(nr) ? 0 : (uint64_t)nr);
		pr_debug("rate %s: loss %.1f%% (base %.1f%%) sent %.0f/s answered %.0f/s: "
			 "%.0f -> %.0f q/s", sv->label, loss * 100, sv->base_loss * 100,
			 send_rate, ans_rate, sv->rate, nr);
		sv->rate = nr;
		gcra_set_rate(&sv->lim, nr);
	}
}

/*
 * Health of a server: the share of its recent attempts that got a reply
 * (any rcode; an RRL slip too: the server is alive and answers over TCP),
 * an EWMA of 250 ms steps that halves the old value each step: a server
 * that answers one query in four falls out of the band (pick_server())
 * after 0.5 s. With too few attempts to measure, it drifts back towards 1
 * (1/64 of the gap per step), so a server left out is tried, and measured,
 * again after about 2 s; one that keeps failing gets ~10 % of its share.
 */
static void health_step(struct server *sv, uint64_t sent, uint64_t replied)
{
	uint32_t h = READ_ONCE(sv->health);

	uint32_t old = h;

	if (sent >= 8) {
		uint32_t x = replied >= sent ? 65535u
					     : (uint32_t)(replied * 65535 / sent);

		h = (h + x) / 2;
	} else {
		h += (65535u - h + 63) / 64;	/* reaches 65535 */
	}
	if (h != old)	/* the workers read it on every pick: no idle writes */
		WRITE_ONCE(sv->health, (uint16_t)h);
}

/*
 * @sv answers part of its UDP queries with TC=1, the slip of a rate
 * limiter that only applies to UDP: ask it over pipelined TCP from now on
 * (TCP_CONN_MAX). The rate learned from that limiter does not apply to
 * TCP: start again from the ceiling.
 */
static void tcp_mode_on(struct engine *e, struct server *sv, uint64_t slips,
			uint64_t sent)
{
	WRITE_ONCE(sv->tcp_mode, (uint8_t)1);
	sv->rate = sv->rate_max;
	gcra_set_rate(&sv->lim, sv->rate);
	sv->base_loss = 0;
	sv->last_dir = 0;
	sv->a_ns = 0;		/* a new rate window */
	TRACE_EVENT(TR_RATE, isinf(sv->rate) ? 0 : (uint64_t)sv->rate);
	if (++e->ntcpmode <= 20)
		pr_info("[%s] %s: %llu of %llu UDP answers were TC=1 slips (it limits "
			"UDP answers per client): asking it over TCP%s", e->cfg->phase,
			sv->label, (unsigned long long)slips, (unsigned long long)sent,
			e->ntcpmode == 20 ? " (more such servers are only counted: "
			"\"tcp\" in --stats-file)" : "");
	else
		pr_debug("[%s] %s: asking it over TCP (%llu of %llu UDP answers were "
			 "TC=1)", e->cfg->phase, sv->label, (unsigned long long)slips,
			 (unsigned long long)sent);
}

static void control(struct engine *e, double dt)
{
	uint64_t now = now_ns();
	uint32_t nsick = 0;

	for (uint32_t i = 0; i < g_srv.n; i++) {
		struct server *sv = &g_srv.s[i];
		uint64_t sent = 0, ans = 0, to = 0, slip = 0, ds, da, dto, dsl;

		for (int k = 0; k < e->nw + e->nt; k++) {
			const struct scnt *c = k < e->nw ? &e->wk[k].sc[i]
							 : &e->tt[k - e->nw].sc[i];

			sent += READ_ONCE(c->sent);
			ans += READ_ONCE(c->ans);
			to += READ_ONCE(c->to);
			slip += READ_ONCE(c->slip);
		}
		ds = sent - sv->c_sent;
		da = ans - sv->c_ans;
		dto = to - sv->c_to;
		dsl = slip - sv->c_slip;
		sv->c_sent = sent;
		sv->c_ans = ans;
		sv->c_to = to;
		sv->c_slip = slip;
		health_step(sv, ds, da + dsl);
		/* 4 slips and at least 1 in 50 UDP answers within 250 ms */
		if (dsl >= 4 && dsl * 50 >= ds && sv->kind == SRV_AUTH &&
		    !READ_ONCE(sv->tcp_mode) && !e->cfg->no_tcp_pipeline)
			tcp_mode_on(e, sv, dsl, ds);

		if (!sv->a_ns) {
			sv->a_ns = now;
			sv->a_sent = sent;
			sv->a_to = to;
			sv->a_ans = ans;
			sv->a_slip = slip;
		} else if (now - sv->a_ns >= NSEC_PER_SEC && sent - sv->a_sent >= 100) {
			double dss = (double)(sent - sv->a_sent);
			double secs = (double)(now - sv->a_ns) / 1e9;
			uint64_t sl = slip - sv->a_slip;

			/* a slip is a lost answer to the rate control (it was one) */
			rate_step(sv, (double)(to - sv->a_to + sl) / dss, dss / secs,
				  (double)(ans - sv->a_ans) / secs,
				  sl >= 2 && (double)sl * 100 >= dss);
			sv->a_ns = now;
			sv->a_sent = sent;
			sv->a_to = to;
			sv->a_ans = ans;
			sv->a_slip = slip;
		}
		if (da > 0 || dsl > 0) {
			sv->sick_ms = 1000;
		} else if (dto >= 10 && !srv_sick(sv, now)) {
			WRITE_ONCE(sv->sick_until, now + (uint64_t)sv->sick_ms * NSEC_PER_MSEC);
			sv->sick_events++;
			TRACE_EVENT(TR_SICK, i);
			pr_debug("server %s marked sick for %u ms", sv->label, sv->sick_ms);
			sv->sick_ms = MIN(sv->sick_ms * 2, 30000u);
		}
		nsick += srv_sick(sv, now);
	}
	e->nsick = nsick;
	(void)dt;
}

static void human(double v, char *buf, size_t n)
{
	if (v >= 1e6)
		snprintf(buf, n, "%.2fM", v / 1e6);
	else if (v >= 1e4)
		snprintf(buf, n, "%.1fk", v / 1e3);
	else
		snprintf(buf, n, "%.0f", v);
}

/* "4m10s", "37s" */
static void dur(uint64_t ns, char *buf, size_t n)
{
	uint64_t sec = ns / NSEC_PER_SEC;

	if (sec >= 3600)
		snprintf(buf, n, "%lluh%02llum", (unsigned long long)(sec / 3600),
			 (unsigned long long)(sec / 60 % 60));
	else if (sec >= 60)
		snprintf(buf, n, "%llum%02llus", (unsigned long long)(sec / 60),
			 (unsigned long long)(sec % 60));
	else
		snprintf(buf, n, "%llus", (unsigned long long)sec);
}

/*
 * One progress line. After the classic fields, a "|" and what explains a
 * slow run: tasks waiting for a server (pend), the TCP queue and whether
 * it stops the workers (tcpq, "full"), units handed out past the
 * checkpoint's low watermark (win, --ckpt-window) and how long that
 * watermark has not moved (stall), fallbacks to the resolvers, RRL slips,
 * queries per second over pipelined TCP and the connections open (pipe,
 * conns), NXDOMAIN-cut and lame-cut addresses and servers marked sick.
 */
/* How long the low watermark has not moved; 0 before it was first seen. */
static uint64_t lw_stalled(const struct engine *e, uint64_t now)
{
	return e->lw_since && now > e->lw_since ? now - e->lw_since : 0;
}

/* Track the low watermark (controller thread); @now is the caller's clock. */
static void lw_track(struct engine *e, uint64_t now)
{
	uint64_t lw;

	if (!e->w)
		return;
	lw = writer_low_watermark(e->w);
	if (lw != e->lw_seen || !e->lw_since) {
		e->lw_seen = lw;
		e->lw_since = now;
	}
}

static void progress(struct engine *e, const struct engine_stats *s,
		     const struct engine_stats *prev, double dt, uint64_t now)
{
	char a[32], b[32], c[32], d[32], pend[32], win[32], fb[32], nx[32], st[32],
	     lm[32], pp[32];
	uint64_t done = e->w ? writer_low_watermark(e->w) : s->done;
	uint64_t inflight = 0, npend = 0;
	uint32_t conns = 0;
	uint32_t tcpq = __atomic_load_n(&e->tq.backlog, __ATOMIC_RELAXED);
	bool tfull = tcpq >= (uint32_t)MIN(e->nt * TCP_BACKLOG, TCP_BACKLOG_MAX);

	for (int i = 0; i < e->nw; i++) {
		inflight += READ_ONCE(e->wk[i].inflight);
		npend += READ_ONCE(e->wk[i].npending);
		conns += READ_ONCE(e->wk[i].ntc);
	}
	human((double)(s->sent - prev->sent) / dt, a, sizeof(a));
	human((double)(s->tcpsent - prev->tcpsent) / dt, pp, sizeof(pp));
	human((double)(s->recv - prev->recv) / dt, b, sizeof(b));
	human((double)done, c, sizeof(c));
	human((double)e->src->total, d, sizeof(d));
	human((double)npend, pend, sizeof(pend));
	human((double)s->fallback, fb, sizeof(fb));
	human((double)s->nxcut, nx, sizeof(nx));
	human((double)s->lamecut, lm, sizeof(lm));
	win[0] = st[0] = 0;
	if (e->w) {
		/* absolute units, so the window is right after --resume too */
		uint64_t hi = READ_ONCE(e->unit_hi);

		lw_track(e, now);
		human((double)(hi > done ? hi - done : 0), win, sizeof(win));
		if (lw_stalled(e, now) >= (uint64_t)e->cfg->stats_sec * NSEC_PER_SEC)
			dur(lw_stalled(e, now), st, sizeof(st));
	}
	if (e->src->total)
		pr_info("[%s] %s/%s (%.1f%%) send %s/s recv %s/s inflight %llu "
			"retries %llu lost %llu | pend %s tcpq %u%s%s%s%s%s fb %s "
			"slip %llu pipe %s/s conns %u nx-cut %s lame %s sick %u",
			e->cfg->phase, c, d,
			100.0 * (double)done / (double)e->src->total, a, b,
			(unsigned long long)inflight,
			(unsigned long long)s->retries,
			(unsigned long long)s->lost, pend, tcpq, tfull ? " full" : "",
			win[0] ? " win " : "", win, st[0] ? " stall " : "", st, fb,
			(unsigned long long)s->slip, pp, conns, nx, lm, e->nsick);
	else
		pr_info("[%s] %s done, send %s/s recv %s/s inflight %llu "
			"retries %llu lost %llu | pend %s tcpq %u%s%s%s%s%s fb %s "
			"slip %llu pipe %s/s conns %u nx-cut %s lame %s sick %u",
			e->cfg->phase, c, a, b,
			(unsigned long long)inflight,
			(unsigned long long)s->retries,
			(unsigned long long)s->lost, pend, tcpq, tfull ? " full" : "",
			win[0] ? " win " : "", win, st[0] ? " stall " : "", st, fb,
			(unsigned long long)s->slip, pp, conns, nx, lm, e->nsick);
}

/* ---------------------------------------------------------------------- */
/* Monitoring: who holds the checkpoint window, --stats-file              */
/* ---------------------------------------------------------------------- */

/* "10.1.2.3" for PTR tasks, the query name otherwise */
static void task_name(const struct task *t, char *buf, size_t n)
{
	if (t->qtype == DNS_T_PTR && t->ip) {
		char ip[16];

		ip4_text(t->ip, ip);
		snprintf(buf, n, "%s", ip);
	} else if (dns_wire_to_text(t->qname, buf, n) < 0) {
		snprintf(buf, n, "?");
	}
}

/*
 * holder_describe() - where the task of the low-watermark unit is.
 * @e:    engine (controller thread)
 * @unit: the unit
 * @buf:  out: one line of text
 *
 * Asks every worker (probe_answer()) and waits up to 300 ms; a worker that
 * does not answer is blocked, which is worth saying too. Then the TCP
 * threads and the TCP queue. Return: true if the task was found.
 */
static bool holder_describe(struct engine *e, uint64_t unit, char *buf, size_t n)
{
	uint32_t seq = e->probe_seq + 1;
	int silent = -1;
	char name[300];

	__atomic_store_n(&e->probe_unit, unit, __ATOMIC_RELAXED);
	__atomic_store_n(&e->probe_seq, seq, __ATOMIC_RELEASE);
	for (int k = 0; k < 300; k++) {
		silent = -1;
		for (int i = 0; i < e->nw && silent < 0; i++)
			if (__atomic_load_n(&e->wk[i].probe_ack, __ATOMIC_ACQUIRE) != seq &&
			    !__atomic_load_n(&e->wk[i].exited, __ATOMIC_ACQUIRE))
				silent = i;
		if (silent < 0)
			break;
		usleep(1000);
	}
	for (int i = 0; i < e->nw; i++) {
		const struct probe_res *r = &e->wk[i].probe;

		if (__atomic_load_n(&e->wk[i].probe_ack, __ATOMIC_ACQUIRE) != seq ||
		    !r->found)
			continue;
		task_name(&r->t, name, sizeof(name));
		snprintf(buf, n, "unit %llu (%s) in worker %d, %s for %.1f s, %u sends, "
			 "set %u, last server %s%s%s%s",
			 (unsigned long long)unit, name, i,
			 r->state == SL_INFLIGHT ? "waiting for a reply" :
			 "waiting to be sent", (double)r->age_ns / 1e9, r->sends,
			 r->t.srvset, r->srv < g_srv.n ? g_srv.s[r->srv].label : "none",
			 r->tcp ? " (over TCP)" : "",
			 r->t.flags & TASK_F_FALLBACK ? ", fell back to the resolvers" : "",
			 r->t.flags & TASK_F_NXAUDIT ? ", nx-audit" : "");
		return true;
	}
	for (int i = 0; i < e->nt; i++)
		if (__atomic_load_n(&e->tt[i].cur_unit, __ATOMIC_RELAXED) == unit) {
			snprintf(buf, n, "unit %llu is being asked over TCP by tcp-%d",
				 (unsigned long long)unit, i);
			return true;
		}
	{
		struct list_head *p;
		size_t pos = 0;
		bool hit = false;

		pthread_mutex_lock(&e->tq.lock);
		for (p = e->tq.jobs.next; p != &e->tq.jobs; p = p->next) {
			const struct tcp_job *j = list_entry(p, struct tcp_job, node);

			pos++;
			if (j->t.unit == unit) {
				task_name(&j->t, name, sizeof(name));
				hit = true;
				break;
			}
		}
		pthread_mutex_unlock(&e->tq.lock);
		if (hit) {
			snprintf(buf, n, "unit %llu (%s) waits in the TCP queue at "
				 "position %zu", (unsigned long long)unit, name, pos);
			return true;
		}
	}
	if (silent >= 0)
		snprintf(buf, n, "unit %llu not found; worker %d did not answer in "
			 "300 ms (blocked: writer ring full?)", (unsigned long long)unit,
			 silent);
	else
		snprintf(buf, n, "unit %llu not in any slot or TCP job: waiting in a "
			 "worker's input ring (all slots busy) or done and not yet "
			 "written", (unsigned long long)unit);
	return false;
}

/* JSON string to @f; "?" if it does not fit the buffer */
static void json_str(FILE *f, const char *s)
{
	char b[1024], *p = format_json_str(b, b + sizeof(b) - 1, s, strlen(s));

	if (!p) {
		fputs("\"?\"", f);
		return;
	}
	fwrite(b, 1, (size_t)(p - b), f);
}

#define TOP_SERVERS	15
#define TOP_SETS	10

/*
 * stats_file_write() - one JSON snapshot of the run into cfg->stats_file.
 *
 * Written to FILE.tmp and renamed, so a reader never sees half a file.
 * Rates are per second over the time since the previous snapshot. A
 * failure is reported once and the run goes on.
 */
static void stats_file_write(struct engine *e, const struct engine_stats *s,
			     uint64_t now, bool final)
{
	const struct engine_cfg *cfg = e->cfg;
	double dt = e->sf_last && !final ? (double)(now - e->sf_last) / 1e9
					 : (double)(now - e->t0) / 1e9;
	uint64_t lw = e->w ? writer_low_watermark(e->w) : s->done;
	uint64_t prod = READ_ONCE(e->produced), hi = READ_ONCE(e->unit_hi);
	uint32_t top[TOP_SERVERS], ntop = 0, tops[TOP_SETS], ntops = 0;
	uint64_t topv[TOP_SERVERS], topsv[TOP_SETS];
	uint32_t nauth = 0, nsick = 0, nlim = 0, ntcp = 0;
	char holder[1024];
	bool have_holder = false;
	FILE *f;
	int rc;

	if (dt <= 0)
		dt = 1e-9;
	/*
	 * Busiest servers by queries sent: since the last snapshot, or over
	 * the whole phase in its final snapshot (the last interval is often
	 * nearly idle).
	 */
	if (final)
		for (uint32_t i = 0; i < g_srv.n; i++)
			g_srv.s[i].f_sent = g_srv.s[i].f_ans = g_srv.s[i].f_to =
				g_srv.s[i].f_slip = 0;
	for (uint32_t i = 0; i < g_srv.n; i++) {
		struct server *sv = &g_srv.s[i];
		uint64_t d = sv->c_sent - sv->f_sent;
		uint32_t k;

		nauth += sv->kind == SRV_AUTH;
		nsick += srv_sick(sv, now);
		ntcp += READ_ONCE(sv->tcp_mode);
		nlim += !isinf(sv->rate) && sv->rate < sv->rate_max;
		if (!d || (ntop == TOP_SERVERS && d <= topv[ntop - 1]))
			continue;
		k = ntop < TOP_SERVERS ? ntop++ : ntop - 1;
		while (k > 0 && topv[k - 1] < d) {
			topv[k] = topv[k - 1];
			top[k] = top[k - 1];
			k--;
		}
		topv[k] = d;
		top[k] = i;
	}
	/* server sets that hold the most slots right now */
	for (uint32_t set = 0; set < g_srv.nsets; set++) {
		uint64_t q = 0;
		uint32_t k;

		for (int i = 0; i < e->nw; i++)
			q += READ_ONCE(e->wk[i].setq[set]);
		if (!q || (ntops == TOP_SETS && q <= topsv[ntops - 1]))
			continue;
		k = ntops < TOP_SETS ? ntops++ : ntops - 1;
		while (k > 0 && topsv[k - 1] < q) {
			topsv[k] = topsv[k - 1];
			tops[k] = tops[k - 1];
			k--;
		}
		topsv[k] = q;
		tops[k] = set;
	}
	if (!final && e->w && lw_stalled(e, now) >= 5 * NSEC_PER_SEC) {
		holder_describe(e, lw, holder, sizeof(holder));
		have_holder = true;
	}

	f = fopen(e->sf_tmp, "w");
	if (!f)
		goto fail;
	{
		time_t tt = (time_t)(wall_ns() / NSEC_PER_SEC);
		struct tm tm;
		char ts[32];

		gmtime_r(&tt, &tm);
		strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);
		fprintf(f, "{\"time\":\"%s\",\"phase\":", ts);
	}
	json_str(f, cfg->phase);
	fprintf(f, ",\"final\":%s,\"elapsed_s\":%.1f,\"threads\":%d,\"tcp_threads\":%d,"
		"\"window_per_thread\":%d,\"interval_s\":%.1f,\n",
		final ? "true" : "false", (double)(now - e->t0) / 1e9, e->nw, e->nt,
		cfg->window, dt);
	fprintf(f, "\"units\":{\"done\":%llu,\"total\":%llu,\"tasks_produced\":%llu,"
		"\"handed_out\":%llu,\"window\":%llu,\"stall_s\":%.1f},\n",
		(unsigned long long)lw, (unsigned long long)e->src->total,
		(unsigned long long)prod, (unsigned long long)hi,
		(unsigned long long)(e->w && hi > lw ? hi - lw : 0),
		(double)lw_stalled(e, now) / 1e9);
	{
		static const struct engine_stats zero;
		const struct engine_stats *p0 = final ? &zero : &e->sf_prev;

		fprintf(f, "\"rate\":{\"send\":%.1f,\"recv\":%.1f,\"done\":%.1f},\n",
			(double)(s->sent - p0->sent) / dt,
			(double)(s->recv - p0->recv) / dt,
			(double)(s->done - p0->done) / dt);
	}
#define J(f_) fprintf(f, "\"" #f_ "\":%llu,", (unsigned long long)s->f_)
	fputs("\"totals\":{", f);
	J(tasks); J(done); J(sent); J(recv); J(answered); J(nxdomain); J(nodata);
	J(servfail); J(refused); J(formerr); J(timeouts); J(retries); J(lost);
	J(bogus); J(stray); J(tcp); J(fallback); J(sendfail); J(slip); J(nxcut);
	J(nxaudit); J(lamecut); J(lameaudit); J(lamebad); J(uncut);
	J(tcpsent); J(tcpopen); J(tcpdrop); J(tcpfail);
	fprintf(f, "\"nxbad\":%llu},\n", (unsigned long long)s->nxbad);
#undef J
	fputs("\"workers\":[", f);
	for (int i = 0; i < e->nw; i++)
		fprintf(f, "%s{\"id\":%d,\"inflight\":%u,\"pending\":%u,"
			"\"tcp_conns\":%u,\"exited\":%s}",
			i ? "," : "", i, READ_ONCE(e->wk[i].inflight),
			READ_ONCE(e->wk[i].npending), READ_ONCE(e->wk[i].ntc),
			__atomic_load_n(&e->wk[i].exited, __ATOMIC_ACQUIRE) ? "true" : "false");
	{
		uint32_t tq = __atomic_load_n(&e->tq.backlog, __ATOMIC_RELAXED);

		fprintf(f, "],\n\"tcp\":{\"backlog\":%u,\"full\":%s,\"busy\":[", tq,
			tq >= (uint32_t)MIN(e->nt * TCP_BACKLOG, TCP_BACKLOG_MAX) ?
			"true" : "false");
	}
	for (int i = 0; i < e->nt; i++) {
		uint64_t u = __atomic_load_n(&e->tt[i].cur_unit, __ATOMIC_RELAXED);

		if (u == UNIT_NONE)
			fprintf(f, "%snull", i ? "," : "");
		else
			fprintf(f, "%s%llu", i ? "," : "", (unsigned long long)u);
	}
	fprintf(f, "]},\n\"servers\":{\"total\":%u,\"auth\":%u,\"sick\":%u,"
		"\"rate_limited\":%u,\"tcp\":%u,\"sets\":%u},\n", g_srv.n, nauth,
		nsick, nlim, ntcp, g_srv.nsets);
	fputs("\"top_servers\":[", f);
	for (uint32_t k = 0; k < ntop; k++) {
		const struct server *sv = &g_srv.s[top[k]];

		fprintf(f, "%s\n {\"server\":", k ? "," : "");
		json_str(f, sv->label);
		fprintf(f, ",\"kind\":\"%s\",\"sent_s\":%.1f,\"ans_s\":%.1f,"
			"\"timeout_s\":%.1f,\"slip_s\":%.1f,\"srtt_ms\":%.1f,"
			"\"health\":%.2f,\"tcp\":%s,\"tcp_qmax\":%u,\"sick\":%s,"
			"\"rate\":",
			sv->kind == SRV_AUTH ? "auth" : "resolver",
			(double)(sv->c_sent - sv->f_sent) / dt,
			(double)(sv->c_ans - sv->f_ans) / dt,
			(double)(sv->c_to - sv->f_to) / dt,
			(double)(sv->c_slip - sv->f_slip) / dt,
			(double)READ_ONCE(sv->srtt_us) / 1000.0,
			(double)READ_ONCE(sv->health) / 65535.0,
			READ_ONCE(sv->tcp_mode) ? "true" : "false",
			READ_ONCE(sv->tcp_qmax),
			srv_sick(sv, now) ? "true" : "false");
		if (isinf(sv->rate))
			fputs("null}", f);
		else
			fprintf(f, "%.1f}", sv->rate);
	}
	fputs("],\n\"top_sets\":[", f);
	for (uint32_t k = 0; k < ntops; k++) {
		const struct srvset *set = &g_srv.sets[tops[k]];

		fprintf(f, "%s\n {\"set\":%u,\"slots\":%llu,\"size\":%u,\"servers\":[",
			k ? "," : "", tops[k], (unsigned long long)topsv[k], set->n);
		for (uint32_t j = 0; j < set->n && j < 3; j++) {
			if (j)
				fputc(',', f);
			json_str(f, g_srv.s[set->idx[j]].label);
		}
		fputs("]}", f);
	}
	fputs("],\n\"holder\":", f);
	if (have_holder)
		json_str(f, holder);
	else
		fputs("null", f);
	fputs("}\n", f);
	rc = ferror(f);
	if (fclose(f) || rc)
		goto fail;
	if (rename(e->sf_tmp, cfg->stats_file))
		goto fail;
	/* the next snapshot's rates start here */
	for (uint32_t i = 0; i < g_srv.n; i++) {
		struct server *sv = &g_srv.s[i];

		sv->f_sent = sv->c_sent;
		sv->f_ans = sv->c_ans;
		sv->f_to = sv->c_to;
		sv->f_slip = sv->c_slip;
	}
	e->sf_prev = *s;
	e->sf_last = now;
	return;
fail:
	if (!e->sf_warned) {
		e->sf_warned = true;
		pr_warn("--stats-file %s: %s (no further snapshots are reported)",
			cfg->stats_file, strerror(errno));
	}
	unlink(e->sf_tmp);
	e->sf_last = now;
}

/* ---------------------------------------------------------------------- */
/* Run                                                                    */
/* ---------------------------------------------------------------------- */

/*
 * usable_cpus() - CPUs this process may run on: the affinity mask that
 * taskset, cpusets (containers) and systemd CPUAffinity= set, not every
 * online CPU of the host. Falls back to the online count when the mask
 * cannot be read (more CPUs than a cpu_set_t holds).
 */
static long usable_cpus(void)
{
	cpu_set_t set;

	if (sched_getaffinity(0, sizeof(set), &set) == 0)
		return CPU_COUNT(&set);
	return sysconf(_SC_NPROCESSORS_ONLN);
}

/**
 * engine_cfg_defaults() - sensible defaults for every knob.
 * @c: config to fill
 */
void engine_cfg_defaults(struct engine_cfg *c)
{
	long n = usable_cpus();

	memset(c, 0, sizeof(*c));
	c->threads = (int)MIN(MAX(n, 1), 16);
	c->window = 8192;
	c->tcp_threads = 2;
	c->retries = 6;
	c->servfail_retries = -1;
	c->timeout_ms = 1000;
	c->min_rto_ms = 150;
	c->max_rto_ms = 4000;
	c->edns = true;
	c->rcvbuf = 8 << 20;
	c->sndbuf = 4 << 20;
	c->stats_sec = 5;
	c->phase = "run";
}

static void worker_init(struct engine *e, struct worker *w, int id)
{
	const struct engine_cfg *cfg = e->cfg;

	w->e = e;
	w->id = id;
	w->fd = udp_socket(cfg->rcvbuf, cfg->sndbuf);
	if (w->fd < 0)
		die("cannot create UDP socket: %s", strerror(errno));
	spsc_init(&w->in, IN_RING, sizeof(struct task));
	ec_init(&w->in_ec);
	w->nslots = (uint32_t)cfg->window;
	w->slots = xaligned_alloc(CACHELINE, w->nslots * sizeof(struct slot));
	INIT_LIST_HEAD(&w->free);
	INIT_LIST_HEAD(&w->pending);
	for (uint32_t i = 0; i < w->nslots; i++) {
		INIT_LIST_HEAD(&w->slots[i].node);
		w->slots[i].state = SL_FREE;
		list_add_tail(&w->slots[i].node, &w->free);
	}
	for (uint32_t i = 0; i < WHEEL_SIZE; i++)
		INIT_LIST_HEAD(&w->wheel[i]);
	w->txmap = xcalloc(65536, sizeof(*w->txmap));
	w->ep = epoll_create1(EPOLL_CLOEXEC);
	if (w->ep < 0)
		die("epoll_create1: %s", strerror(errno));
	w->tc = xcalloc(TCP_CONN_MAX, sizeof(*w->tc));
	for (uint32_t i = 0; i < TCP_CONN_MAX; i++)
		w->tc[i].fd = -1;
	w->tcx = xcalloc(MAX(g_srv.n, 1), sizeof(*w->tcx));
	w->sc = xcalloc(g_srv.n, sizeof(*w->sc));
	w->setq = xcalloc(MAX(g_srv.nsets, 1), sizeof(*w->setq));
	rng_seed_random(&w->rng);
	w->rxb = xaligned_alloc(CACHELINE, (size_t)BATCH * sizeof(*w->rxb));
	for (int i = 0; i < BATCH; i++) {
		w->txm[i].msg_hdr.msg_iov = &w->txv[i];
		w->txm[i].msg_hdr.msg_iovlen = 1;
		w->rxv[i].iov_base = w->rxb[i];
		w->rxv[i].iov_len = DNS_RX_MAX;
		w->rxm[i].msg_hdr.msg_iov = &w->rxv[i];
		w->rxm[i].msg_hdr.msg_iovlen = 1;
		w->rxm[i].msg_hdr.msg_name = &w->rxa[i];
	}
	if (e->w) {
		bring_init(&w->em.ring, EM_RING);
		w->em.w = e->w;
	}
	w->em.scratch = xmalloc(sizeof(struct emit_buf));
}

static void worker_destroy(struct worker *w)
{
	close(w->fd);
	for (uint32_t i = 0; i < TCP_CONN_MAX; i++) {
		DBG_ASSERT(w->tc[i].state == TC_FREE);
		free(w->tc[i].obuf);
		free(w->tc[i].ibuf);
	}
	free(w->tc);
	free(w->tcx);
	close(w->ep);
	spsc_free(&w->in);
	free(w->slots);
	free(w->txmap);
	free(w->sc);
	free(w->setq);
	free(w->rxb);
	if (w->em.ring.buf)
		bring_free(&w->em.ring);
	free(w->em.scratch);
}

static void join_checked(pthread_t th)
{
	pthread_join(th, NULL);
}

static pthread_t spawn(void *(*fn)(void *), void *arg)
{
	pthread_t th;
	pthread_attr_t at;
	int r;

	pthread_attr_init(&at);
	pthread_attr_setstacksize(&at, 1 << 20);
	r = pthread_create(&th, &at, fn, arg);
	pthread_attr_destroy(&at);
	if (r)
		die("pthread_create: %s", strerror(r));
	return th;
}

/**
 * engine_run() - run @src to completion through @sink.
 * @cfg:  knobs
 * @src:  task stream (owned by the caller)
 * @sink: result handling; with sink->writer set, the writer thread runs too
 * @st:   out: totals
 *
 * All signals the program handles are blocked in the threads started here,
 * so only the main thread (which waits in this function) runs handlers.
 *
 * Return: 0, 1 on a source error, 130 if interrupted.
 */
int engine_run(const struct engine_cfg *cfg, struct source *src,
	       struct sink *sink, struct engine_stats *st)
{
	struct engine *e = xaligned_alloc(CACHELINE, sizeof(*e));
	struct engine_stats prev = { 0 }, cur = { 0 };
	struct emitter **ems;
	pthread_t prod, wr = 0;
	sigset_t block, old;
	uint64_t last_ctl, last_stat;
	bool dead_checked = false;
	int rc = 0;

	e->cfg = cfg;
	e->src = src;
	e->sink = sink;
	__atomic_store_n(&g_drain_until, 0, __ATOMIC_RELAXED);
	e->w = sink->writer;
	e->nw = MAX(cfg->threads, 1);
	e->nt = MAX(cfg->tcp_threads, 1);
	ec_init(&e->space_ec);
	gcra_set_rate(&e->global, cfg->rate);
	pthread_mutex_init(&e->tq.lock, NULL);
	pthread_cond_init(&e->tq.cond, NULL);
	INIT_LIST_HEAD(&e->tq.jobs);

	/*
	 * The per-run counters (struct scnt) start at zero, so the
	 * controller's snapshots of them must too. Left over from an earlier
	 * run (NS discovery, wildcard probes, the previous pass) they made the
	 * first deltas wrap: a rate step with ~100 % "loss" at ~1.8e19 q/s,
	 * which cut the rate and left prev_send/prev_ans poisoned, so that the
	 * next real congestion was learned as rate-independent base loss.
	 * The learned rate, base loss and sickness carry over on purpose.
	 */
	for (uint32_t i = 0; i < g_srv.n; i++) {
		struct server *sv = &g_srv.s[i];

		sv->c_sent = sv->c_ans = sv->c_to = sv->c_slip = 0;
		sv->f_sent = sv->f_ans = sv->f_to = sv->f_slip = 0;
		sv->a_sent = sv->a_to = sv->a_ans = sv->a_slip = sv->a_ns = 0;
		sv->prev_send = sv->prev_ans = 0;
		sv->last_dir = 0;
	}

	if (cfg->stats_file) {
		size_t l = strlen(cfg->stats_file);

		e->sf_tmp = xmalloc(l + 5);
		memcpy(e->sf_tmp, cfg->stats_file, l);
		memcpy(e->sf_tmp + l, ".tmp", 5);
	}
	e->wk = xaligned_alloc(CACHELINE, (size_t)e->nw * sizeof(*e->wk));
	for (int i = 0; i < e->nw; i++)
		worker_init(e, &e->wk[i], i);
	e->tt = xaligned_alloc(CACHELINE, (size_t)e->nt * sizeof(*e->tt));
	for (int i = 0; i < e->nt; i++) {
		e->tt[i].e = e;
		e->tt[i].cur_unit = UNIT_NONE;
		e->tt[i].sc = xcalloc(g_srv.n, sizeof(*e->tt[i].sc));
		rng_seed_random(&e->tt[i].rng);
		if (e->w) {
			bring_init(&e->tt[i].em.ring, EM_RING / 4);
			e->tt[i].em.w = e->w;
		}
		e->tt[i].em.scratch = xmalloc(sizeof(struct emit_buf));
	}
	ems = xcalloc((size_t)(e->nw + e->nt), sizeof(*ems));
	for (int i = 0; i < e->nw; i++)
		ems[i] = &e->wk[i].em;
	for (int i = 0; i < e->nt; i++)
		ems[e->nw + i] = &e->tt[i].em;

	sigemptyset(&block);
	sigaddset(&block, SIGINT);
	sigaddset(&block, SIGTERM);
	sigaddset(&block, SIGHUP);
	pthread_sigmask(SIG_BLOCK, &block, &old);
	if (e->w) {
		writer_bind(e->w, ems, e->nw + e->nt);
		wr = spawn(writer_main, e->w);
	}
	for (int i = 0; i < e->nw; i++)
		e->wk[i].th = spawn(worker_main, &e->wk[i]);
	for (int i = 0; i < e->nt; i++)
		e->tt[i].th = spawn(tcp_main, &e->tt[i]);
	prod = spawn(producer_main, e);
	pthread_sigmask(SIG_SETMASK, &old, NULL);

	/* The calling thread is the controller. */
	e->t0 = now_ns();
	last_ctl = last_stat = e->t0;
	for (;;) {
		bool all = true;
		uint64_t now;

		usleep(50 * 1000);
		for (int i = 0; i < e->nw; i++)
			if (!__atomic_load_n(&e->wk[i].exited, __ATOMIC_ACQUIRE))
				all = false;
		/*
		 * Workers leave once everything they hold went to the TCP
		 * queue; the run is not over until that queue is empty, and
		 * until then progress, the stats file and rate control go on.
		 */
		if (all && __atomic_load_n(&e->tq.backlog, __ATOMIC_RELAXED))
			all = false;
		now = now_ns();
		if (stop_level() >= 1)
			(void)tcp_must_stop();	/* starts the drain deadline */
		if (now - last_ctl >= 250 * NSEC_PER_MSEC) {
			TRACE_BEGIN(tr_ctl);
			control(e, (double)(now - last_ctl) / 1e9);
			TRACE_END(tr_ctl, TR_CONTROL, g_srv.n);
			last_ctl = now;
		}
		if (!dead_checked && !cfg->no_dead_check &&
		    now - e->t0 >= 10 * NSEC_PER_SEC) {
			struct engine_stats chk;

			sum_stats(e, &chk);
			dead_checked = true;
			if (chk.sent >= 100 && chk.recv == 0) {
				pr_err("[%s] no server answered any of %llu queries in "
				       "10 s: check -r, the network and the firewall",
				       cfg->phase, (unsigned long long)chk.sent);
				e->src_error = 1;
				engine_request_stop(2);
			}
		}
		if (cfg->stats_sec && now - last_stat >= cfg->stats_sec * NSEC_PER_SEC) {
			sum_stats(e, &cur);
			progress(e, &cur, &prev, (double)(now - last_stat) / 1e9, now);
			if (g_ev.f)
				fflush(g_ev.f);
			prev = cur;
			last_stat = now;
			/* -v: name the task that holds the checkpoint back */
			if (g_log_level >= LOG_DEBUG && e->w &&
			    lw_stalled(e, now) >= 2ull * cfg->stats_sec * NSEC_PER_SEC) {
				char h[1024];

				holder_describe(e, e->lw_seen, h, sizeof(h));
				pr_debug("[%s] checkpoint held %.0f s by %s", cfg->phase,
					 (double)lw_stalled(e, now) / 1e9, h);
			}
		}
		if (cfg->stats_file &&
		    now - e->sf_last >= (uint64_t)(cfg->stats_sec ? cfg->stats_sec : 5) *
					NSEC_PER_SEC) {
			struct engine_stats sf;

			sum_stats(e, &sf);
			lw_track(e, now);
			stats_file_write(e, &sf, now, false);
		}
		if (all)
			break;
	}
	join_checked(prod);
	for (int i = 0; i < e->nw; i++)
		join_checked(e->wk[i].th);
	pthread_mutex_lock(&e->tq.lock);
	e->tq.closed = true;
	pthread_cond_broadcast(&e->tq.cond);
	pthread_mutex_unlock(&e->tq.lock);
	for (int i = 0; i < e->nt; i++)
		join_checked(e->tt[i].th);
	if (e->w) {
		writer_finish(e->w);
		join_checked(wr);
	}
	/* jobs left in the TCP queue after a hard stop */
	while (!list_empty(&e->tq.jobs)) {
		struct tcp_job *j = list_first_entry(&e->tq.jobs, struct tcp_job, node);

		list_del_init(&j->node);
		free(j);
	}

	memset(st, 0, sizeof(*st));
	sum_stats(e, st);
	st->secs = (double)(now_ns() - e->t0) / 1e9;
	if (cfg->stats_file)
		stats_file_write(e, st, now_ns(), true);	/* the phase's last word */
	if (g_ev.f)
		fflush(g_ev.f);
	st->interrupted = stop_level() > 0;
	if (e->src_error)
		rc = 1;
	else if (st->interrupted)
		rc = 130;

	for (int i = 0; i < e->nw; i++)
		worker_destroy(&e->wk[i]);
	for (int i = 0; i < e->nt; i++) {
		free(e->tt[i].sc);
		if (e->tt[i].em.ring.buf)
			bring_free(&e->tt[i].em.ring);
		free(e->tt[i].em.scratch);
	}
	free(e->tt);
	free(e->wk);
	free(ems);
	pthread_mutex_destroy(&e->tq.lock);
	pthread_cond_destroy(&e->tq.cond);
	free(e->sf_tmp);
	free(e);
	return rc;
}

struct emit_buf *emitter_scratch(struct emitter *em)
{
	em->scratch->olen = 0;
	em->scratch->llen = 0;
	return em->scratch;
}
