// SPDX-License-Identifier: MIT
/*
 * trace.c - per-thread event buffers, Chrome trace export, profile table,
 *           debug assertion handler.
 */
#include "trace.h"

#include <errno.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifdef DNSFAST_DEBUG
void dbg_fail(const char *cond, const char *file, int line, const char *func)
{
	fprintf(stderr, "dnsfast: invariant violated: %s (%s:%d, %s)\n", cond,
		file, line, func);
	fflush(stderr);
	abort();
}
#endif

#ifdef DNSFAST_TRACE

__thread struct trace_buf *tr_self;
bool g_trace_on;

static pthread_mutex_t tr_lock = PTHREAD_MUTEX_INITIALIZER;
static struct trace_buf *tr_all;
static uint64_t tr_cap = 1u << 18;	/* events per thread, grown lazily */
static uint64_t tr_epoch;

static const char *const ev_name[TR_NEVENTS] = {
	[TR_POLL] = "poll", [TR_SEND] = "sendmmsg", [TR_RECV] = "recv+handle",
	[TR_EXPIRE] = "expire", [TR_REFILL] = "refill", [TR_IDLE] = "idle-wait",
	[TR_EMIT_STALL] = "emit-stall", [TR_DRAIN] = "drain", [TR_FLUSH] = "write",
	[TR_CKPT] = "checkpoint", [TR_WAIT] = "wait", [TR_PRODUCE] = "produce",
	[TR_TCP] = "tcp-query", [TR_CONTROL] = "control",
	[TR_RETRY] = "retry", [TR_TIMEOUT] = "timeout", [TR_FALLBACK] = "fallback",
	[TR_RATE] = "rate-change", [TR_SICK] = "sick", [TR_HANDOFF] = "tcp-handoff",
	[TR_BOGUS] = "bogus", [TR_LOST] = "lost", [TR_SENDERR] = "send-error",
	[TR_SLIP] = "slip", [TR_NXCUT] = "nx-cut",
	[TR_TCPCONN] = "tcp-conn", [TR_TCPDROP] = "tcp-drop",
};

/** trace_set_capacity() - maximum events kept per thread (oldest win). */
void trace_set_capacity(uint64_t events)
{
	tr_cap = MAX(events, 1024);
}

/**
 * trace_thread_start() - give the calling thread a buffer and a name.
 * @fmt: printf-style thread name, e.g. "worker-3"
 *
 * Buffers are kept until trace_dump(): engine phases start and stop their
 * threads, and every phase stays visible in the trace.
 */
void trace_thread_start(const char *fmt, ...)
{
	struct trace_buf *b = xcalloc(1, sizeof(*b));
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(b->name, sizeof(b->name), fmt, ap);
	va_end(ap);
	b->tid = (uint32_t)syscall(SYS_gettid);
	b->born = now_ns();
	pthread_mutex_lock(&tr_lock);
	if (!tr_epoch)
		tr_epoch = b->born;
	b->next = tr_all;
	tr_all = b;
	pthread_mutex_unlock(&tr_lock);
	tr_self = b;
}

void trace_thread_end(void)
{
	if (tr_self)
		tr_self->died = now_ns();
	tr_self = NULL;
}

/**
 * trace_record() - append one event to the calling thread's buffer.
 * @t0:  start (ns)
 * @dur: duration (ns), 0 for an instant
 * @ev:  enum trace_ev
 * @arg: argument
 *
 * Aggregates are always updated; the event itself is stored until the
 * buffer reaches the capacity, after which only aggregates continue.
 */
void trace_record(uint64_t t0, uint64_t dur, int ev, uint64_t arg)
{
	struct trace_buf *b = tr_self;
	struct trace_rec *r;

	b->cnt[ev]++;
	b->ns[ev] += dur;
	if (dur > b->max[ev])
		b->max[ev] = dur;
	if (b->n == b->cap) {
		uint64_t nc = b->cap ? b->cap * 2 : 4096;

		if (b->cap >= tr_cap) {
			b->dropped++;
			return;
		}
		nc = MIN(nc, tr_cap);
		b->r = xrealloc(b->r, nc * sizeof(*b->r));
		b->cap = nc;
	}
	r = &b->r[b->n++];
	r->t0 = t0;
	r->dur = (uint32_t)MIN(dur, UINT32_MAX);
	r->ev = (uint16_t)ev;
	r->arg = arg;
}

/**
 * trace_dump() - write every buffer as Chrome trace event JSON.
 * @path: output file
 *
 * Return: 0 or -1.
 */
int trace_dump(const char *path)
{
	FILE *f = fopen(path, "w");
	uint64_t total = 0, dropped = 0;
	bool first = true;

	if (!f) {
		pr_err("trace: %s: %s", path, strerror(errno));
		return -1;
	}
	setvbuf(f, NULL, _IOFBF, 1 << 20);
	fputs("{\"displayTimeUnit\":\"ms\",\"traceEvents\":[\n", f);
	pthread_mutex_lock(&tr_lock);
	for (struct trace_buf *b = tr_all; b; b = b->next) {
		fprintf(f, "%s{\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":1,\"tid\":%u,"
			"\"args\":{\"name\":\"%s\"}}", first ? "" : ",\n", b->tid, b->name);
		first = false;
		for (uint64_t i = 0; i < b->n; i++) {
			const struct trace_rec *r = &b->r[i];
			double ts = (double)(r->t0 - tr_epoch) / 1e3;

			if (r->ev < TR_NSPANS)
				fprintf(f, ",\n{\"name\":\"%s\",\"ph\":\"X\",\"pid\":1,\"tid\":%u,"
					"\"ts\":%.3f,\"dur\":%.3f,\"args\":{\"n\":%llu}}",
					ev_name[r->ev], b->tid, ts, (double)r->dur / 1e3,
					(unsigned long long)r->arg);
			else
				fprintf(f, ",\n{\"name\":\"%s\",\"ph\":\"i\",\"s\":\"t\",\"pid\":1,"
					"\"tid\":%u,\"ts\":%.3f,\"args\":{\"arg\":%llu}}",
					ev_name[r->ev], b->tid, ts, (unsigned long long)r->arg);
		}
		total += b->n;
		dropped += b->dropped;
	}
	pthread_mutex_unlock(&tr_lock);
	fputs("\n]}\n", f);
	if (fclose(f)) {
		pr_err("trace: %s: %s", path, strerror(errno));
		return -1;
	}
	pr_info("trace: %llu events written to %s%s (open in ui.perfetto.dev)",
		(unsigned long long)total, path,
		dropped ? " (buffers full: later events only counted)" : "");
	return 0;
}

/* Thread class = name without the "-N" index: "worker-3 [pass 1/3]" -> "worker". */
static void thread_class(const char *name, char *out, size_t n)
{
	size_t l = strcspn(name, "-[ ");

	snprintf(out, n, "%.*s", (int)l, name);
}

/**
 * trace_profile() - aggregated table per thread class and event.
 * @f: output
 */
void trace_profile(FILE *f)
{
	struct agg {
		char cls[16];
		uint64_t life, threads;
		uint64_t cnt[TR_NEVENTS], ns[TR_NEVENTS], max[TR_NEVENTS];
	} a[16];
	int na = 0;
	uint64_t now = now_ns();

	memset(a, 0, sizeof(a));
	pthread_mutex_lock(&tr_lock);
	for (struct trace_buf *b = tr_all; b; b = b->next) {
		char cls[16];
		int k;

		thread_class(b->name, cls, sizeof(cls));
		for (k = 0; k < na && strcmp(a[k].cls, cls); k++)
			;
		if (k == na) {
			if (na == (int)ARRAY_SIZE(a))
				continue;
			snprintf(a[na++].cls, sizeof(a[0].cls), "%s", cls);
		}
		a[k].threads++;
		a[k].life += (b->died ? b->died : now) - b->born;
		for (int e = 0; e < TR_NEVENTS; e++) {
			a[k].cnt[e] += b->cnt[e];
			a[k].ns[e] += b->ns[e];
			a[k].max[e] = MAX(a[k].max[e], b->max[e]);
		}
	}
	pthread_mutex_unlock(&tr_lock);
	fprintf(f, "\nprofile (wall time per thread class; %% = share of the threads' lifetime)\n");
	fprintf(f, "%-11s %-12s %10s %11s %10s %10s %6s\n", "thread", "event", "count",
		"total ms", "mean us", "max us", "%");
	for (int k = 0; k < na; k++) {
		fprintf(f, "%-11s %-12s %10llu %11.1f %10s %10s %6s\n", a[k].cls,
			"(lifetime)", (unsigned long long)a[k].threads,
			(double)a[k].life / 1e6, "", "", "100");
		for (int e = 0; e < TR_NEVENTS; e++) {
			if (!a[k].cnt[e])
				continue;
			if (e < TR_NSPANS)
				fprintf(f, "%-11s %-12s %10llu %11.1f %10.1f %10.1f %6.1f\n", "",
					ev_name[e], (unsigned long long)a[k].cnt[e],
					(double)a[k].ns[e] / 1e6,
					(double)a[k].ns[e] / 1e3 / (double)a[k].cnt[e],
					(double)a[k].max[e] / 1e3,
					a[k].life ? 100.0 * (double)a[k].ns[e] / (double)a[k].life : 0);
			else
				fprintf(f, "%-11s %-12s %10llu\n", "", ev_name[e],
					(unsigned long long)a[k].cnt[e]);
		}
	}
}

#endif /* DNSFAST_TRACE */
