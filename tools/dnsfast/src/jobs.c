// SPDX-License-Identifier: MIT
/*
 * jobs.c - multi-pass runs with checkpoint and resume.
 *
 * Pass 1 reads the real input. Every later pass reads the lost file of the
 * pass before it, with every per-server ceiling scaled by --pass-factor,
 * so stragglers get a calmer second chance. Files, for -o out.txt:
 *
 *   out.txt              results of every pass (appended)
 *   out.txt.ckpt         pass + low watermark (removed when the job ends)
 *   out.txt.lost.passN   unanswered tasks of pass N (intermediate)
 *   out.txt.lost         unanswered after the last pass (only if any)
 */
#include "app.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

uint64_t hash_str(uint64_t h, const char *s)
{
	h = fnv1a64(h, s ? s : "(null)", s ? strlen(s) + 1 : 7);
	return h;
}

/**
 * hash_file_identity() - mix a file's identity (not its contents) in.
 * @h:    running hash
 * @path: file
 *
 * Device, inode, size and mtime: cheap, and enough to notice that the
 * input of an interrupted job was replaced or edited.
 */
uint64_t hash_file_identity(uint64_t h, const char *path)
{
	struct stat st;

	h = hash_str(h, path);
	if (path && strcmp(path, "-") && stat(path, &st) == 0) {
		uint64_t v[4] = { (uint64_t)st.st_dev, (uint64_t)st.st_ino,
				  (uint64_t)st.st_size,
				  (uint64_t)st.st_mtim.tv_sec * NSEC_PER_SEC +
				  (uint64_t)st.st_mtim.tv_nsec };

		h = fnv1a64(h, v, sizeof(v));
	}
	return h;
}

static char *__printf(1, 2) strf(const char *fmt, ...)
{
	va_list ap;
	char *s = NULL;
	int n;

	va_start(ap, fmt);
	n = vasprintf(&s, fmt, ap);
	va_end(ap);
	if (n < 0)
		die("out of memory");
	return s;
}

static char *suffixed(const char *a, const char *suffix)
{
	size_t la = strlen(a), ls = strlen(suffix);
	char *s = xmalloc(la + ls + 1);

	memcpy(s, a, la);
	memcpy(s + la, suffix, ls + 1);
	return s;
}

static bool file_nonempty(const char *p)
{
	struct stat st;

	return stat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}

static bool file_empty_or_missing(const char *p)
{
	struct stat st;

	return stat(p, &st) != 0 || st.st_size == 0;
}

/**
 * drop_partial_line() - check a file a resumed run appends to, and cut an
 *                       unterminated last line off it.
 * @path:       output or lost file
 * @must_exist: it holds results from before the checkpoint
 *
 * A run that died in the middle of a write(2) (kill -9 between two pages,
 * a full disk or a file size limit: write(2) stores what fits and the next
 * call fails) leaves half a line at the end. Appending to it would glue
 * the first record of the resumed run onto it: a garbled output line, and
 * in a lost file, which is the input of the next pass, a task that is
 * never asked again. Every byte after the last checkpoint belongs to
 * units at or above its low watermark, which the resumed run redoes, so
 * the fragment can go.
 *
 * Return: 0, or -1 if the file is missing or could not be repaired (logged).
 */
static int drop_partial_line(const char *path, bool must_exist)
{
	char buf[4096];
	struct stat st;
	off_t end, pos;
	int fd = open(path, O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		/*
		 * The writer creates the file when a run starts, so a missing
		 * one was deleted while the job was interrupted (or running).
		 * Resuming would silently lose everything before the
		 * checkpoint.
		 */
		if (errno == ENOENT && !must_exist)
			return 0;
		if (errno == ENOENT)
			pr_err("%s is gone: the results before the checkpoint cannot "
			       "be recovered; use --force to start over", path);
		else
			pr_err("%s: %s", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size == 0) {
		close(fd);
		return 0;
	}
	end = pos = st.st_size;		/* pos: end of the part not scanned yet */
	while (pos > 0) {
		size_t n = (size_t)MIN((off_t)sizeof(buf), pos);
		off_t base = pos - (off_t)n;
		ssize_t r = pread(fd, buf, n, base);

		if (r != (ssize_t)n) {
			pr_err("%s: read: %s", path, r < 0 ? strerror(errno) : "short read");
			close(fd);
			return -1;
		}
		while (n && buf[n - 1] != '\n')
			n--;
		pos = base + (off_t)n;
		if (n)
			break;
	}
	if (pos != end) {
		if (ftruncate(fd, pos) || fsync(fd)) {
			pr_err("%s: cannot cut the incomplete last line: %s", path,
			       strerror(errno));
			close(fd);
			return -1;
		}
		pr_warn("%s: removed an incomplete last line (%lld bytes) left by "
			"the interrupted run", path, (long long)(end - pos));
	}
	close(fd);
	return 0;
}

/**
 * job_run() - run all passes of a job.
 * @o: options
 * @j: job description (source factory, sink factory, fingerprint)
 *
 * Return: 0 = everything answered, 2 = some tasks unanswered after the
 * last pass, 130 = interrupted (resume with --resume), 1 = error.
 */
int job_run(struct opts *o, struct job *j)
{
	bool to_file = o->out && strcmp(o->out, "-") != 0;
	struct stat ost;
	char *ckpt = NULL, *final_lost = NULL, *base = NULL;
	char **pass_lost;
	uint32_t pass = 1, last_pass = 0;
	uint64_t skip = 0, total_lost = 0;
	bool resumed = false, done = false, tmp_base = false;
	int rc = 0;
	struct ckpt c;

	/* a device or FIFO is a stream like stdout: no files next to it */
	if (to_file && stat(o->out, &ost) == 0 && !S_ISREG(ost.st_mode))
		to_file = false;
	if (to_file) {
		ckpt = suffixed(o->out, ".ckpt");
		if (!o->no_lost)
			final_lost = o->lost ? xstrdup(o->lost) : suffixed(o->out, ".lost");
	} else if (o->lost && !o->no_lost) {
		final_lost = xstrdup(o->lost);
	}
	if (o->resume && !ckpt) {
		pr_err("--resume needs -o FILE (the checkpoint lives next to it)");
		return 1;
	}
	if (ckpt) {
		int r = ckpt_read(ckpt, &c);

		if (r == 0 && !o->resume && !o->force) {
			pr_err("%s exists: an earlier run of this job was interrupted. "
			       "Use --resume to continue it or --force to start over", ckpt);
			goto fail;
		}
		if (r == 0 && o->resume) {
			if (c.cfg_hash != j->hash) {
				pr_err("%s belongs to a different job (options or input "
				       "changed); use --force to start over", ckpt);
				goto fail;
			}
			pass = MAX(c.pass, 1u);
			skip = c.unit;
			o->seed = c.seed;
			resumed = true;
			pr_info("resuming pass %u at unit %llu", pass,
				(unsigned long long)skip);
		} else if (r == -EINVAL && !o->force) {
			pr_err("%s is unreadable; use --force to start over", ckpt);
			goto fail;
		} else if (r != 0 && o->resume) {
			pr_warn("no checkpoint %s; starting from the beginning", ckpt);
		}
	}
	if (!resumed && o->lost && final_lost && !o->force && file_nonempty(final_lost)) {
		pr_err("%s exists and is not empty; use --force to overwrite it",
		       final_lost);
		goto fail;
	}
	if (!resumed && to_file && !o->force && file_nonempty(o->out)) {
		pr_err("%s exists and is not empty; use --force to overwrite it",
		       o->out);
		goto fail;
	}
	if (!o->seed_set && !resumed) {
		struct rng r;

		rng_seed_random(&r);
		o->seed = rng_next(&r) >> 1;
	}
	if (o->passes < 1)
		o->passes = 1;

	/* where each pass writes its unanswered tasks */
	if (final_lost) {
		base = xstrdup(final_lost);
	} else if (o->passes > 1 && ckpt) {
		/*
		 * --no-lost with a checkpoint: the intermediate files must
		 * have a name a resumed process finds again, which a name
		 * with our pid is not. They are removed when the job ends.
		 */
		base = suffixed(o->out, ".lost");
	} else if (o->passes > 1) {
		const char *tmp = getenv("TMPDIR");

		base = strf("%s/dnsfast-%u.lost", tmp && *tmp ? tmp : "/tmp",
			    (unsigned)getpid());
		tmp_base = true;
	}
	pass_lost = xcalloc((size_t)o->passes + 1, sizeof(*pass_lost));
	for (int k = 1; k <= o->passes; k++)
		pass_lost[k] = o->passes == 1 ? (base ? xstrdup(base) : NULL)
					     : strf("%s.pass%u", base, (unsigned)k);

	for (; pass <= (uint32_t)o->passes; pass++) {
		struct writer_cfg wc = { 0 };
		struct engine_stats st;
		struct source *src;
		struct writer *w;
		struct sink *k;
		char phase[32];
		uint64_t lostn, lines;
		bool complete, more;
		int er;

		src = j->make(o, j->ctx, pass, pass > 1 ? pass_lost[pass - 1] : NULL,
			      skip);
		if (!src) {
			rc = 1;
			break;
		}
		wc.out_path = o->out;
		wc.lost_path = pass_lost[pass];
		wc.ckpt_path = ckpt;
		wc.cfg_hash = j->hash;
		wc.pass = pass;
		wc.start_unit = skip;
		wc.seed = o->seed;
		wc.append = resumed || pass > 1;
		wc.lost_append = resumed && skip > 0;
		wc.unit_window = o->ckpt_window;
		if (resumed && ((to_file &&
				 drop_partial_line(o->out, skip > 0 || pass > 1)) ||
				(wc.lost_append && wc.lost_path &&
				 drop_partial_line(wc.lost_path, true)))) {
			src->destroy(src);
			rc = 1;
			break;
		}
		w = writer_open(&wc);
		if (!w) {
			src->destroy(src);
			rc = 1;
			break;
		}
		k = j->sink(o, j->ctx, w);
		snprintf(phase, sizeof(phase), "pass %u/%d", pass, o->passes);
		o->ec.phase = phase;
		/*
		 * Later passes re-ask only what got no answer before: names
		 * that are never answered can make a whole pass silent, which
		 * is not a dead resolver (pass 1 already proved it answers).
		 */
		o->ec.no_dead_check = pass > 1;
		er = engine_run(&o->ec, src, k, &st);
		src->destroy(src);
		complete = er == 0 && !st.interrupted;
		lostn = writer_lost(w);
		lines = writer_lines(w);
		more = complete && pass < (uint32_t)o->passes && lostn > 0;
		if (writer_close(w, complete && !more))
			rc = 1;
		pr_info("%s: %llu tasks, %llu sent, %llu with data, %llu NXDOMAIN, "
			"%llu NODATA, %llu lost, %llu retries, %llu via TCP, "
			"%llu fallback, %llu bogus, %llu slip, %llu lines, %.1f s (%.0f q/s)",
			phase, (unsigned long long)st.tasks,
			(unsigned long long)st.sent, (unsigned long long)st.answered,
			(unsigned long long)st.nxdomain, (unsigned long long)st.nodata,
			(unsigned long long)lostn, (unsigned long long)st.retries,
			(unsigned long long)st.tcp, (unsigned long long)st.fallback,
			(unsigned long long)st.bogus, (unsigned long long)st.slip,
			(unsigned long long)lines,
			st.secs, st.secs > 0 ? (double)st.sent / st.secs : 0.0);
		if (st.nxcut || st.nxaudit)
			pr_info("%s: %llu addresses not asked (their /24 is NXDOMAIN), "
				"%llu asked as a check, %llu checks failed", phase,
				(unsigned long long)st.nxcut,
				(unsigned long long)st.nxaudit,
				(unsigned long long)st.nxbad);
		if (st.uncut)
			pr_info("%s: %llu /24s are no longer cut: a check got an answer "
				"there", phase, (unsigned long long)st.uncut);
		if (st.lamecut || st.lameaudit)
			pr_info("%s: %llu addresses lost as \"lame\" without a query "
				"(their /24 has no working server), %llu asked as a check, "
				"%llu checks failed", phase,
				(unsigned long long)st.lamecut,
				(unsigned long long)st.lameaudit,
				(unsigned long long)st.lamebad);
		sink_free(k);
		if (!complete) {
			rc = rc ? rc : (er ? er : 130);
			if (ckpt && er != 1)
				pr_info("interrupted; continue with the same command "
					"plus --resume");
			break;
		}
		skip = 0;
		resumed = false;
		if (more) {
			if (ckpt) {
				struct ckpt nc = { j->hash, pass + 1, 0, o->seed };

				if (ckpt_write(ckpt, &nc))
					pr_warn("checkpoint %s: %s", ckpt, strerror(errno));
			}
			srv_scale_rates(o->pass_factor);
			continue;
		}
		last_pass = pass;
		total_lost = lostn;
		done = true;
		break;
	}

	if (done) {
		if (o->passes > 1) {
			for (uint32_t k = 1; k < last_pass; k++)
				unlink(pass_lost[k]);
			if (final_lost)
				rename(pass_lost[last_pass], final_lost);
			else
				unlink(pass_lost[last_pass]);
		}
		if (final_lost && file_empty_or_missing(final_lost))
			unlink(final_lost);
		else if (final_lost && total_lost)
			pr_info("%llu tasks without an answer are in %s",
				(unsigned long long)total_lost, final_lost);
		if (!rc && total_lost)
			rc = 2;
	}
	/*
	 * Pass files named after our pid serve no later run (there is no
	 * checkpoint to resume from): an interrupted or failed job must not
	 * leave them in $TMPDIR.
	 */
	if (!done && tmp_base)
		for (int k = 1; k <= o->passes; k++)
			unlink(pass_lost[k]);
	for (int k = 1; k <= o->passes; k++)
		free(pass_lost[k]);
	free(pass_lost);
	free(base);
	free(ckpt);
	free(final_lost);
	return rc;
fail:
	free(ckpt);
	free(final_lost);
	return 1;
}
