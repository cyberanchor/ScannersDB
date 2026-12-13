/* SPDX-License-Identifier: MIT */
/*
 * trace.h - built-in tracing, profiling counters and debug assertions.
 *
 * Compiled in with -DDNSFAST_TRACE (make prof, make trace, make tsan) and
 * compiled out completely otherwise: every macro below becomes an empty
 * statement, so the release binary carries no cost.
 *
 * Each thread records into its own buffer (no locks, no shared cache
 * lines): spans with a start time and a duration, and instant events.
 * Spans wrap batches (one sendmmsg, one recvmmsg, one writer drain), not
 * single packets, so tracing costs two clock reads per batch.
 *
 *   --trace FILE   Chrome trace event JSON, open in https://ui.perfetto.dev
 *                  or chrome://tracing: one track per thread
 *   --profile      table per thread class and event: count, total, mean,
 *                  max, and the share of the thread's lifetime
 *
 * DBG_ASSERT() checks invariants (slot states, txid map, ring bounds) when
 * built with -DDNSFAST_DEBUG (make debug, make trace, make tsan) and aborts
 * with file, line and function, so ASan/UBSan print a stack trace.
 */
#ifndef DNSFAST_TRACE_H
#define DNSFAST_TRACE_H

#include "compat.h"

enum trace_ev {
	/* spans */
	TR_POLL, TR_SEND, TR_RECV, TR_EXPIRE, TR_REFILL, TR_IDLE,
	TR_EMIT_STALL, TR_DRAIN, TR_FLUSH, TR_CKPT, TR_WAIT, TR_PRODUCE,
	TR_TCP, TR_CONTROL, TR_NSPANS,
	/* instants */
	TR_RETRY = TR_NSPANS, TR_TIMEOUT, TR_FALLBACK, TR_RATE, TR_SICK,
	TR_HANDOFF, TR_BOGUS, TR_LOST, TR_SENDERR, TR_SLIP, TR_NXCUT,
	TR_TCPCONN, TR_TCPDROP,
	TR_NEVENTS
};

#ifdef DNSFAST_TRACE

/**
 * struct trace_rec - one recorded event (24 bytes).
 * @t0:  start, ns (now_ns())
 * @dur: duration in ns (0 for instants), saturated at 4.29 s
 * @ev:  enum trace_ev
 * @arg: event argument (batch size, server index, new rate, ...)
 */
struct trace_rec {
	uint64_t t0;
	uint32_t dur;
	uint16_t ev;
	uint16_t pad;
	uint64_t arg;
};

struct trace_buf {
	struct trace_rec *r;
	uint64_t n, cap, dropped;
	uint32_t tid;
	char name[32];
	uint64_t born, died;
	uint64_t cnt[TR_NEVENTS], ns[TR_NEVENTS], max[TR_NEVENTS];
	struct trace_buf *next;
};

extern __thread struct trace_buf *tr_self;
extern bool g_trace_on;

void trace_thread_start(const char *fmt, ...) __printf(1, 2);
void trace_thread_end(void);
void trace_record(uint64_t t0, uint64_t dur, int ev, uint64_t arg);
int trace_dump(const char *path);
void trace_profile(FILE *f);
void trace_set_capacity(uint64_t events);

#define TRACE_BEGIN(v)		uint64_t v = g_trace_on ? now_ns() : 0
#define TRACE_END(v, ev, arg)	do { if (g_trace_on && tr_self) \
		trace_record(v, now_ns() - (v), (ev), (uint64_t)(arg)); } while (0)
#define TRACE_EVENT(ev, arg)	do { if (g_trace_on && tr_self) \
		trace_record(now_ns(), 0, (ev), (uint64_t)(arg)); } while (0)
#define TRACE_THREAD(...)	do { if (g_trace_on) trace_thread_start(__VA_ARGS__); } while (0)
#define TRACE_THREAD_END()	do { if (g_trace_on) trace_thread_end(); } while (0)

#else

#define TRACE_BEGIN(v)		do { } while (0)
#define TRACE_END(v, ev, arg)	do { } while (0)
#define TRACE_EVENT(ev, arg)	do { } while (0)
#define TRACE_THREAD(...)	do { } while (0)
#define TRACE_THREAD_END()	do { } while (0)

#endif /* DNSFAST_TRACE */

#ifdef DNSFAST_DEBUG
void dbg_fail(const char *cond, const char *file, int line,
	      const char *func) __noreturn;
#define DBG_ASSERT(c)	do { if (unlikely(!(c))) \
		dbg_fail(#c, __FILE__, __LINE__, __func__); } while (0)
#define DBG_ONLY(x)	x
#else
#define DBG_ASSERT(c)	do { } while (0)
#define DBG_ONLY(x)
#endif

#endif /* DNSFAST_TRACE_H */
