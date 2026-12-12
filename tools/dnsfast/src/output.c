// SPDX-License-Identifier: MIT
/*
 * output.c - the writer thread, emit(), and checkpoint files.
 *
 * Exactly-once accounting, at-least-once output:
 *
 * Each record carries the unit it completes and how many tasks that unit
 * has. The writer counts completions per unit in a ring of unit_window
 * counters and advances the low watermark (lw) over the prefix of fully
 * completed units. A checkpoint stores lw only after every byte of output
 * for those units has been written and fdatasync()ed, so after a crash the
 * run resumes at lw: nothing is missed, and at most the units in flight at
 * the time of the crash are printed twice.
 *
 * The producer never runs more than unit_window units ahead of lw, which
 * bounds the counter ring (2 bytes per unit) and the work a crash makes
 * --resume redo. One slow task holds lw, so the window also caps how
 * many units can be done while it is outstanding (--ckpt-window).
 */
#include "engine.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libgen.h>
#include <sys/stat.h>
#include <unistd.h>

#define UNIT_WINDOW_DEF	(1u << 20)
#define UNIT_DONE	0x8000u
#define OBUF_SIZE	(1u << 20)
#define LBUF_SIZE	(256u << 10)
#define CKPT_EVERY_NS	(2 * NSEC_PER_SEC)

enum { REC_RESULT = 1 };

/**
 * struct rec_hdr - payload header of one writer record.
 * @unit: unit completed by this task (UNIT_NONE: nothing to account)
 * @olen: bytes of output text that follow
 * @llen: bytes of lost-file text after the output text
 * @nsub: tasks in the unit
 */
struct rec_hdr {
	uint64_t unit;
	uint32_t olen;
	uint32_t llen;
	uint8_t nsub;
	uint8_t pad[7];
};

struct writer {
	struct writer_cfg cfg;
	int out_fd, lost_fd;
	bool out_file, lost_file;
	char *obuf, *lbuf;
	size_t olen, llen;
	struct emitter **ems;
	int nem;
	struct eventcount ec;		/* data available */
	struct eventcount space_ec;	/* ring space freed / lw moved */
	uint16_t *cnt;
	uint64_t uwin, umask;		/* unit window: size (power of 2), size - 1 */
	uint64_t lw;
	uint64_t lines, lost;
	int finish;
	int io_error;
	uint64_t last_ckpt;
	uint64_t ckpt_lw;
	bool warned_big;
};

/* ---------------------------------------------------------------------- */
/* Checkpoint files                                                       */
/* ---------------------------------------------------------------------- */

/* One "key value" line: value in @base, digits only, no sign, no overflow. */
static bool ckpt_field(const char **pp, const char *key, int base, uint64_t max,
		       uint64_t *v)
{
	const char *p = *pp;
	size_t kl = strlen(key);
	uint64_t x = 0;
	int nd = 0;

	if (strncmp(p, key, kl) || p[kl] != ' ')
		return false;
	for (p += kl + 1;; p++, nd++) {
		int d = *p >= '0' && *p <= '9' ? *p - '0' :
			base == 16 && *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : -1;

		if (d < 0)
			break;
		if (x > (max - (uint64_t)d) / (uint64_t)base)
			return false;		/* overflow */
		x = x * (uint64_t)base + (uint64_t)d;
	}
	if (!nd || *p != '\n')
		return false;
	*v = x;
	*pp = p + 1;
	return true;
}

/**
 * ckpt_read() - load a checkpoint.
 * @path: file
 * @c:    out
 *
 * The format is exactly what ckpt_write() produces; anything else (a sign,
 * a number that does not fit, junk on a line, a missing line) is corrupt.
 * fscanf() used to accept "unit -1" as 2^64-1, which would have skipped
 * the whole job on resume.
 *
 * Return: 0, -ENOENT when absent, -EINVAL when unreadable or corrupt.
 */
int ckpt_read(const char *path, struct ckpt *c)
{
	FILE *f = fopen(path, "r");
	char text[256];
	const char *p = text;
	uint64_t pass;
	size_t n;

	if (!f)
		return errno == ENOENT ? -ENOENT : -EINVAL;
	memset(c, 0, sizeof(*c));
	n = fread(text, 1, sizeof(text) - 1, f);
	fclose(f);
	text[n] = 0;
	if (strlen(text) != n || strncmp(p, "dnsfast-checkpoint 1\n", 21))
		return -EINVAL;
	p += 21;
	if (!ckpt_field(&p, "hash", 16, UINT64_MAX, &c->cfg_hash) ||
	    !ckpt_field(&p, "pass", 10, UINT32_MAX, &pass) ||
	    !ckpt_field(&p, "unit", 10, UINT64_MAX, &c->unit) ||
	    !ckpt_field(&p, "seed", 10, UINT64_MAX, &c->seed) || *p)
		return -EINVAL;
	c->pass = (uint32_t)pass;
	return 0;
}

static int fsync_dir_of(const char *path)
{
	char *copy = xstrdup(path);
	int fd = open(dirname(copy), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int r = -1;

	if (fd >= 0) {
		r = fsync(fd);
		close(fd);
	}
	free(copy);
	return r;
}

/**
 * ckpt_write() - replace a checkpoint atomically.
 * @path: file
 * @c:    contents
 *
 * Write to "<path>.tmp", fsync, rename over @path, fsync the directory:
 * after a crash the file is either the old or the new checkpoint.
 *
 * Return: 0 or -1 (errno set).
 */
int ckpt_write(const char *path, const struct ckpt *c)
{
	char tmp[4096], text[256];
	int fd, n;

	if ((size_t)snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= sizeof(tmp)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	n = snprintf(text, sizeof(text),
		     "dnsfast-checkpoint 1\nhash %016" PRIx64 "\npass %" PRIu32
		     "\nunit %" PRIu64 "\nseed %" PRIu64 "\n",
		     c->cfg_hash, c->pass, c->unit, c->seed);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
	if (fd < 0)
		return -1;
	if (write(fd, text, (size_t)n) != n || fsync(fd)) {
		int e = errno;

		close(fd);
		unlink(tmp);
		errno = e;
		return -1;
	}
	close(fd);
	if (rename(tmp, path))
		return -1;
	fsync_dir_of(path);
	return 0;
}

/* ---------------------------------------------------------------------- */
/* Writer                                                                 */
/* ---------------------------------------------------------------------- */

static int open_out(const char *path, bool append, bool *is_file)
{
	int fd;

	if (!path || strcmp(path, "-") == 0) {
		*is_file = false;
		return STDOUT_FILENO;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC |
		  (append ? O_APPEND : O_TRUNC), 0640);
	*is_file = fd >= 0;
	return fd;
}

/**
 * writer_open() - open output files and set up accounting.
 * @cfg: configuration (copied; strings must outlive the writer)
 *
 * Return: writer, or NULL (error logged).
 */
struct writer *writer_open(const struct writer_cfg *cfg)
{
	struct writer *w = xaligned_alloc(CACHELINE, sizeof(*w));

	w->cfg = *cfg;
	w->out_fd = open_out(cfg->out_path, cfg->append, &w->out_file);
	if (w->out_fd < 0) {
		pr_err("cannot open %s: %s", cfg->out_path, strerror(errno));
		free(w);
		return NULL;
	}
	w->lost_fd = -1;
	if (cfg->lost_path) {
		w->lost_fd = open_out(cfg->lost_path, cfg->lost_append, &w->lost_file);
		if (w->lost_fd < 0) {
			pr_err("cannot open %s: %s", cfg->lost_path, strerror(errno));
			if (w->out_file)
				close(w->out_fd);
			free(w);
			return NULL;
		}
	}
	w->obuf = xmalloc(OBUF_SIZE);
	w->lbuf = xmalloc(LBUF_SIZE);
	w->uwin = cfg->unit_window ? cfg->unit_window : UNIT_WINDOW_DEF;
	DBG_ASSERT((w->uwin & (w->uwin - 1)) == 0);
	w->umask = w->uwin - 1;
	w->cnt = xcalloc(w->uwin, sizeof(*w->cnt));
	ec_init(&w->ec);
	ec_init(&w->space_ec);
	w->lw = cfg->start_unit;
	w->ckpt_lw = cfg->start_unit;
	w->last_ckpt = now_ns();
	return w;
}

static int write_all(int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t r = write(fd, p, n);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += r;
		n -= (size_t)r;
	}
	return 0;
}

int g_epipe;

static void io_fail(struct writer *w, const char *what)
{
	/* "dnsfast ... | head": the reader went away, stop quietly (exit 141) */
	if (errno == EPIPE && !w->out_file) {
		__atomic_store_n(&g_epipe, 1, __ATOMIC_RELAXED);
		w->io_error = 1;
		engine_request_stop(2);
		return;
	}
	if (!w->io_error)
		pr_err("writing %s failed: %s; stopping (the checkpoint keeps the "
		       "last durable position)", what, strerror(errno));
	w->io_error = 1;
	engine_request_stop(2);
}

static void flush_out(struct writer *w)
{
	TRACE_BEGIN(tr_fl);

	if (w->olen && !w->io_error &&
	    write_all(w->out_fd, w->obuf, w->olen))
		io_fail(w, w->cfg.out_path ? w->cfg.out_path : "stdout");
	if (w->olen)
		TRACE_END(tr_fl, TR_FLUSH, w->olen);
	w->olen = 0;
	if (w->llen && w->lost_fd >= 0 && !w->io_error &&
	    write_all(w->lost_fd, w->lbuf, w->llen))
		io_fail(w, w->cfg.lost_path);
	w->llen = 0;
}

static void append(struct writer *w, char *buf, size_t *len, size_t cap,
		   const char *p, size_t n, bool is_out)
{
	if (*len + n > cap)
		flush_out(w);
	if (n > cap) {
		/* larger than the buffer: write straight through */
		int fd = is_out ? w->out_fd : w->lost_fd;

		if (!w->io_error && fd >= 0 && write_all(fd, p, n))
			io_fail(w, is_out ? "output" : "lost file");
		return;
	}
	memcpy(buf + *len, p, n);
	*len += n;
}

/* fdatasync()/fsync() that tolerate fds which cannot be synced (pipes,
 * terminals, /dev/null): EINVAL and EROFS mean "nothing to make durable". */
static int sync_fd(int fd, bool data_only)
{
	int r = data_only ? fdatasync(fd) : fsync(fd);

	return r && (errno == EINVAL || errno == EROFS) ? 0 : r;
}

static void checkpoint(struct writer *w, bool force)
{
	uint64_t lw = w->lw;
	struct ckpt c;

	flush_out(w);
	if (!w->cfg.ckpt_path || w->io_error || (!force && lw == w->ckpt_lw))
		return;
	if (w->out_file && sync_fd(w->out_fd, true)) {
		io_fail(w, "output (fdatasync)");
		return;
	}
	if (w->lost_file && sync_fd(w->lost_fd, true)) {
		io_fail(w, "lost file (fdatasync)");
		return;
	}
	c.cfg_hash = w->cfg.cfg_hash;
	c.pass = w->cfg.pass;
	c.unit = lw;
	c.seed = w->cfg.seed;
	if (ckpt_write(w->cfg.ckpt_path, &c))
		pr_warn("checkpoint %s: %s", w->cfg.ckpt_path, strerror(errno));
	else
		w->ckpt_lw = lw;
}

static void account(struct writer *w, uint64_t unit, uint8_t nsub)
{
	uint16_t *c;
	bool moved = false;

	if (unit == UNIT_NONE)
		return;
	DBG_ASSERT(nsub > 0);
	if (unit < w->lw || unit >= w->lw + w->uwin) {
		pr_warn("writer: unit %" PRIu64 " outside window [%" PRIu64 ", +%" PRIu64 ")",
			unit, w->lw, w->uwin);
		return;
	}
	c = &w->cnt[unit & w->umask];
	*c = (uint16_t)(*c + 1);
	if ((*c & 0x7fff) >= nsub)
		*c |= UNIT_DONE;
	uint64_t lw = w->lw;

	while (w->cnt[lw & w->umask] & UNIT_DONE) {
		w->cnt[lw & w->umask] = 0;
		lw++;
		moved = true;
	}
	if (moved)
		smp_store_release(&w->lw, lw);
}

static size_t count_lines(const char *p, size_t n)
{
	size_t k = 0;
	const char *e = p + n;

	while (p < e && (p = memchr(p, '\n', (size_t)(e - p)))) {
		k++;
		p++;
	}
	return k;
}

static bool drain_once(struct writer *w)
{
	bool any = false;

	for (int i = 0; i < w->nem; i++) {
		struct bring *r = &w->ems[i]->ring;
		const struct brec *h;
		int k = 0;

		while (k++ < 4096 && (h = bring_peek(r))) {
			const struct rec_hdr *rh = (const void *)(h + 1);
			const char *body = (const char *)(rh + 1);

			if (rh->olen) {
				append(w, w->obuf, &w->olen, OBUF_SIZE, body,
				       rh->olen, true);
				WRITE_ONCE(w->lines, w->lines +
					   count_lines(body, rh->olen));
			}
			if (rh->llen) {
				if (w->lost_fd >= 0)
					append(w, w->lbuf, &w->llen, LBUF_SIZE,
					       body + rh->olen, rh->llen, false);
				WRITE_ONCE(w->lost, w->lost + 1);
			}
			account(w, rh->unit, rh->nsub);
			bring_release(r);
			any = true;
		}
	}
	if (any)
		ec_notify(&w->space_ec);
	return any;
}

/**
 * writer_main() - writer thread body.
 * @arg: struct writer
 *
 * Sleeps on its eventcount when every emitter ring is empty; checkpoints
 * every two seconds while lw moves; exits once writer_finish() was called
 * and all rings are drained.
 */
void *writer_main(void *arg)
{
	struct writer *w = arg;

	TRACE_THREAD("writer");
	for (;;) {
		TRACE_BEGIN(tr_drain);
		bool any = drain_once(w);
		uint64_t now = now_ns();

		if (any)
			TRACE_END(tr_drain, TR_DRAIN, 0);
		if (now - w->last_ckpt >= CKPT_EVERY_NS) {
			TRACE_BEGIN(tr_ck);
			checkpoint(w, false);
			TRACE_END(tr_ck, TR_CKPT, w->lw);
			w->last_ckpt = now;
		}
		if (any)
			continue;
		if (__atomic_load_n(&w->finish, __ATOMIC_ACQUIRE)) {
			if (!drain_once(w))
				break;
			continue;
		}
		uint32_t key = ec_prepare(&w->ec);
		bool ready = false;

		for (int i = 0; i < w->nem && !ready; i++)
			ready = !bring_empty(&w->ems[i]->ring);
		if (ready || __atomic_load_n(&w->finish, __ATOMIC_ACQUIRE)) {
			ec_cancel(&w->ec);
		} else {
			TRACE_BEGIN(tr_wait);
			ec_wait(&w->ec, key, 500);
			TRACE_END(tr_wait, TR_WAIT, 0);
		}
	}
	flush_out(w);
	TRACE_THREAD_END();
	return NULL;
}

void writer_bind(struct writer *w, struct emitter **ems, int n)
{
	w->ems = ems;
	w->nem = n;
	__atomic_store_n(&w->finish, 0, __ATOMIC_RELAXED);
}

/** writer_finish() - no more records will come; drain and exit. */
void writer_finish(struct writer *w)
{
	__atomic_store_n(&w->finish, 1, __ATOMIC_RELEASE);
	ec_notify(&w->ec);
}

bool writer_unit_window_full(struct writer *w, uint64_t unit)
{
	return unit >= smp_load_acquire(&w->lw) + w->uwin;
}

struct eventcount *writer_space_ec(struct writer *w)
{
	return &w->space_ec;
}

uint64_t writer_low_watermark(struct writer *w)
{
	return smp_load_acquire(&w->lw);
}

uint64_t writer_lines(struct writer *w)
{
	return READ_ONCE(w->lines);
}

uint64_t writer_lost(struct writer *w)
{
	return READ_ONCE(w->lost);
}

/**
 * writer_close() - final flush, checkpoint bookkeeping, close files.
 * @w:        writer (freed)
 * @complete: every unit of the pass is done: the checkpoint is removed
 *            unless a later pass rewrites it
 *
 * Return: 0, or -1 if any write failed during the run.
 */
int writer_close(struct writer *w, bool complete)
{
	int rc;

	flush_out(w);
	if (w->cfg.ckpt_path) {
		if (complete && !w->io_error)
			unlink(w->cfg.ckpt_path);
		else
			checkpoint(w, true);
	}
	if (w->out_file && sync_fd(w->out_fd, false) && !w->io_error)
		io_fail(w, "output (fsync)");
	if (w->lost_file && sync_fd(w->lost_fd, false) && !w->io_error)
		io_fail(w, "lost file (fsync)");
	if (w->out_file)
		close(w->out_fd);
	if (w->lost_file)
		close(w->lost_fd);
	rc = w->io_error ? -1 : 0;
	free(w->obuf);
	free(w->lbuf);
	free(w->cnt);
	free(w);
	return rc;
}

/* ---------------------------------------------------------------------- */
/* emit()                                                                 */
/* ---------------------------------------------------------------------- */

/**
 * emit() - hand one finished task to the writer.
 * @em:   the calling thread's emitter
 * @t:    the task (for unit accounting)
 * @out:  output text (may be empty)
 * @olen: its length
 * @lost: lost-file text (may be empty)
 * @llen: its length
 *
 * Blocks (on a futex, not spinning) while the ring is full. A hard stop
 * drops the record: the unit stays incomplete and is redone on resume.
 *
 * Return: 0, or -1 if the record was dropped.
 */
int emit(struct emitter *em, const struct task *t, const char *out,
	 size_t olen, const char *lost, size_t llen)
{
	struct writer *w = em->w;
	struct rec_hdr *rh;
	size_t max;

	if (!w)
		return 0;
	max = bring_max_record(&em->ring) - sizeof(*rh);
	if (llen > max / 2)
		llen = max / 2;
	if (olen + llen > max) {
		if (!__atomic_exchange_n(&w->warned_big, true, __ATOMIC_RELAXED))
			pr_warn("one reply produced %zu bytes of output; "
				"truncated to %zu", olen, max - llen);
		olen = max - llen;
	}
	for (;;) {
		uint32_t key;

		rh = bring_reserve(&em->ring, (uint32_t)(sizeof(*rh) + olen + llen),
				   REC_RESULT);
		if (rh)
			break;
		em->stalls++;
		em->unflushed = 0;
		ec_notify(&w->ec);
		key = ec_prepare(&w->space_ec);
		rh = bring_reserve(&em->ring, (uint32_t)(sizeof(*rh) + olen + llen),
				   REC_RESULT);
		if (rh) {
			ec_cancel(&w->space_ec);
			break;
		}
		if (__atomic_load_n(&g_stop, __ATOMIC_RELAXED) >= 2) {
			ec_cancel(&w->space_ec);
			return -1;
		}
		TRACE_BEGIN(tr_stall);
		ec_wait(&w->space_ec, key, 20);
		TRACE_END(tr_stall, TR_EMIT_STALL, olen + llen);
	}
	rh->unit = t->unit;
	rh->olen = (uint32_t)olen;
	rh->llen = (uint32_t)llen;
	rh->nsub = t->nsub ? t->nsub : 1;
	if (olen)
		memcpy(rh + 1, out, olen);
	if (llen)
		memcpy((char *)(rh + 1) + olen, lost, llen);
	bring_commit(&em->ring);
	/*
	 * The writer is woken once per worker loop by emitter_flush(); only
	 * a ring that is filling up asks for it right away. Waking it per
	 * record cost two futex syscalls per answer.
	 */
	if (++em->unflushed >= 256 ||
	    em->ring.pend - READ_ONCE(em->ring.tail) > (em->ring.mask + 1) / 2) {
		em->unflushed = 0;
		ec_notify(&w->ec);
	}
	return 0;
}

/**
 * emitter_flush() - wake the writer if records were added since the last
 *                   flush. Called by workers once per event-loop pass.
 * @em: emitter
 */
void emitter_flush(struct emitter *em)
{
	if (em->w && em->unflushed) {
		em->unflushed = 0;
		em->last_flush = now_ns();
		ec_notify(&em->w->ec);
	}
}

/**
 * emitter_flush_lazy() - emitter_flush() once 64 records are waiting or
 *                        5 ms passed: fewer writer wake-ups under load,
 *                        bounded latency when quiet.
 * @em:  emitter
 * @now: now_ns()
 */
void emitter_flush_lazy(struct emitter *em, uint64_t now)
{
	if (em->unflushed >= 64 ||
	    (em->unflushed && now - em->last_flush >= 5 * NSEC_PER_MSEC))
		emitter_flush(em);
}
