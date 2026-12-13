/* SPDX-License-Identifier: MIT */
/*
 * engine.h - the query engine: producer, workers, TCP fallback threads,
 *            writer and controller, wired together by SPSC rings.
 *
 *            +----------+  spsc<task>   +-----------+  bring<record>
 *  source -->| producer |--------------->| worker 0  |-----------------+
 *            |  thread  |--------------->| worker 1  |---------------+ |
 *            +----------+       ...      |   ...     |               v v
 *                                        +-----------+          +--------+
 *                                    TC=1 |  (mutex q)           | writer |--> out
 *                                         v                      +--------+--> .lost
 *                                    +-----------+  bring<record>   ^      --> .ckpt
 *                                    | tcp 0..k  |------------------+
 *                                    +-----------+
 *            controller thread: AIMD rate per server, sick servers,
 *            progress line, signal-driven shutdown.
 *
 * A worker owns one UDP socket, a fixed window of in-flight slots, a
 * 65536-entry transaction id map and a 1 ms timing wheel, and pipelined
 * TCP connections (one per authoritative server that limits UDP answers,
 * in an epoll set). It never blocks on anything but poll(2) on its own
 * socket and epoll set, or a futex when idle.
 *
 * Every task produces exactly one record for the writer (a result, a loss
 * or an empty completion), which is what makes the low-watermark
 * checkpoint exact.
 */
#ifndef DNSFAST_ENGINE_H
#define DNSFAST_ENGINE_H

#include "compat.h"
#include "arch.h"
#include "dns.h"
#include "net.h"
#include "ring.h"
#include "trace.h"

#define TASK_F_NOEDNS	0x01	/* server answered FORMERR to EDNS */
#define TASK_F_FALLBACK	0x02	/* moved from authoritative to recursive */
#define TASK_F_NOSOA	0x04	/* re-asked over TCP: empty NOERROR without SOA */
#define TASK_F_NXCUT	0x08	/* no query: its /24 is NXDOMAIN (RFC 8020) */
#define TASK_F_NXAUDIT	0x10	/* asked although its /24 is NXDOMAIN: a check */
#define TASK_F_LAMECUT	0x20	/* no query: its /24 has no working server */
#define TASK_F_LAMEAUDIT 0x40	/* asked although its /24 is lame: a check */
#define TASK_F_EVLOG	0x80	/* in the --events sample: every step is logged */

#define UNIT_NONE	UINT64_MAX	/* internal tasks without checkpointing */

/**
 * struct task - one question to ask.
 * @unit:   input unit (line, address, counter value) for the checkpoint
 * @ip:     address for PTR tasks (host order), else 0
 * @tag:    free for the source/sink (zone index, resolver index, ...)
 * @srvset: server set to ask
 * @qtype:  RR type
 * @nsub:   number of tasks the unit was split into (one per type)
 * @qlen:   wire length of @qname
 * @flags:  TASK_F_*
 * @qname:  wire name, WIRE_BUF bytes so SIMD kernels may over-read
 */
struct task {
	uint64_t unit;
	uint32_t ip;
	uint32_t tag;
	uint32_t srvset;
	uint16_t qtype;
	uint8_t nsub;
	uint8_t qlen;
	uint8_t flags;
	uint8_t qname[WIRE_BUF] __attribute__((aligned(16)));
};

/**
 * struct source - a stream of tasks.
 * @next:    produce the next task; 1 = task, 0 = end, -1 = fatal error
 * @destroy: release everything
 * @total:   number of units, 0 if unknown (progress display only)
 *
 * Units are numbered 0, 1, 2, ... without gaps, in a deterministic order,
 * so that "skip the first N units" reproduces the same stream on resume.
 */
struct source {
	int (*next)(struct source *s, struct task *t);
	void (*destroy)(struct source *s);
	uint64_t total;
};

struct emitter;

/**
 * struct sink - what to do with finished tasks.
 * @result: a final reply (NOERROR or NXDOMAIN) for @t from server @srv
 * @lost:   no final reply after all retries; @reason is a short word
 * @skipped: @t needs no query, its answer is NXDOMAIN (TASK_F_NXCUT); only
 *          sinks whose sources set that flag (ptr) provide it
 * @ctx:    sink private data
 * @writer: the writer thread to feed, or NULL for in-memory sinks
 *
 * Both callbacks run in worker or TCP threads, concurrently. Sinks with a
 * writer must call emit() exactly once per call.
 */
struct writer;

struct sink {
	void (*result)(struct sink *k, struct emitter *em, const struct task *t,
		       const struct dns_msg *m, uint32_t srv, uint64_t rtt_ns);
	void (*lost)(struct sink *k, struct emitter *em, const struct task *t,
		     const char *reason);
	void (*skipped)(struct sink *k, struct emitter *em, const struct task *t);
	void *ctx;
	struct writer *writer;
};

int emit(struct emitter *em, const struct task *t, const char *out,
	 size_t olen, const char *lost, size_t llen);

/**
 * struct emit_buf - per-thread scratch for formatting one record.
 */
struct emit_buf {
	char out[65536];
	char lost[1024];
	size_t olen, llen;
};

struct emit_buf *emitter_scratch(struct emitter *em);

/* sinks.c: JSON string literal of @s into [p, end); NULL if it does not fit */
char *format_json_str(char *p, char *end, const char *s, size_t n);

/**
 * struct engine_cfg - knobs of one engine run.
 */
struct engine_cfg {
	int threads;
	int window;
	int tcp_threads;
	int retries;
	int servfail_retries;		/* re-sends after SERVFAIL per server set, -1: retries */
	uint32_t timeout_ms, min_rto_ms, max_rto_ms;
	double rate;			/* global ceiling, q/s, 0 = none */
	bool edns;
	bool no_rd;			/* --no-recurse: RD=0 to resolvers too */
	bool no_tcp_pipeline;		/* --no-tcp-pipeline: slips retry over UDP */
	int rcvbuf, sndbuf;
	unsigned stats_sec;
	bool no_dead_check;		/* no "nobody answered in 10 s" abort */
	const char *phase;		/* name for log lines */
	const char *stats_file;		/* JSON snapshot path (--stats-file), or NULL */
	/*
	 * A cut was wrong for the /24 of @t (an NX or lame audit got an
	 * answer): stop cutting it. Return true the first time per /24.
	 * Called from worker and TCP threads; NULL when nothing is cut.
	 */
	bool (*audit_fail)(void *ctx, const struct task *t);
	void *audit_ctx;
};

/**
 * struct engine_stats - totals of a run (summed over workers).
 */
struct engine_stats {
	uint64_t tasks, sent, recv, answered, nxdomain, nodata, servfail,
		 refused, formerr, timeouts, retries, lost, bogus, stray,
		 tcp, fallback, sendfail, slip, nxcut, nxaudit, nxbad, done,
		 lamecut, lameaudit, lamebad, uncut,
		 tcpsent, tcpopen, tcpdrop, tcpfail;
	double secs;
	bool interrupted;
};

void engine_cfg_defaults(struct engine_cfg *c);

/*
 * --events FILE: the life of a sample of tasks (1 in @sample, picked by a
 * hash of the unit or name), one line per step. Appended to, so a resumed
 * job keeps its history. evlog_open() returns -1 with errno set.
 */
int evlog_open(const char *path, uint32_t sample);
void evlog_close(void);
int engine_run(const struct engine_cfg *cfg, struct source *src,
	       struct sink *sink, struct engine_stats *st);

/* Shutdown: 0 = run, 1 = drain (no new tasks), 2 = stop now. */
extern int g_stop;
/* Set when stdout was closed by the reader (EPIPE): exit 141 quietly. */
extern int g_epipe;
void engine_request_stop(int level);

/* ---------------------------------------------------------------------- */
/* Writer (output.c)                                                      */
/* ---------------------------------------------------------------------- */

/**
 * struct writer_cfg - where results go and how progress is saved.
 * @out_path:   output file, NULL or "-" for stdout
 * @lost_path:  file of unanswered tasks, NULL to only count them
 * @ckpt_path:  checkpoint file, NULL to disable resume
 * @cfg_hash:   fingerprint of the job (checkpoint must match)
 * @pass:       pass number (stored in the checkpoint)
 * @start_unit: units below this were done by an earlier run
 * @seed:       job seed (stored in the checkpoint)
 * @append:     append to the output file instead of truncating it
 * @lost_append: same for the lost file
 * @unit_window: units the producer may run ahead of the low watermark
 *              (a power of 2; 0 = 2^20)
 */
struct writer_cfg {
	const char *out_path;
	const char *lost_path;
	const char *ckpt_path;
	uint64_t cfg_hash;
	uint32_t pass;
	uint64_t start_unit;
	uint64_t seed;
	bool append;
	bool lost_append;
	uint32_t unit_window;
};

struct writer *writer_open(const struct writer_cfg *cfg);
int writer_close(struct writer *w, bool complete);
uint64_t writer_low_watermark(struct writer *w);
uint64_t writer_lines(struct writer *w);
uint64_t writer_lost(struct writer *w);

/* engine.c <-> output.c */
void writer_bind(struct writer *w, struct emitter **ems, int n);
void *writer_main(void *arg);
void writer_finish(struct writer *w);
bool writer_unit_window_full(struct writer *w, uint64_t unit);
struct eventcount *writer_space_ec(struct writer *w);

/**
 * struct emitter - one producer side of the writer's input.
 */
struct emitter {
	struct bring ring;
	struct writer *w;
	struct emit_buf *scratch;
	uint64_t stalls;
	uint32_t unflushed;
	uint64_t last_flush;
};

void emitter_flush(struct emitter *em);
void emitter_flush_lazy(struct emitter *em, uint64_t now);

/* ---------------------------------------------------------------------- */
/* Checkpoint                                                             */
/* ---------------------------------------------------------------------- */

/**
 * struct ckpt - contents of a checkpoint file.
 */
struct ckpt {
	uint64_t cfg_hash;
	uint32_t pass;
	uint64_t unit;
	uint64_t seed;
};

int ckpt_read(const char *path, struct ckpt *c);
int ckpt_write(const char *path, const struct ckpt *c);

#endif /* DNSFAST_ENGINE_H */
