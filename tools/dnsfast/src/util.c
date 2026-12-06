// SPDX-License-Identifier: MIT
/*
 * util.c - logging, fatal errors, allocation wrappers, RNG seeding.
 */
#include "compat.h"

#include <errno.h>
#include <pthread.h>
#include <sys/random.h>
#include <unistd.h>

int g_log_level = LOG_INFO;

static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;

/**
 * log_msg() - one line to stderr with a UTC timestamp and level tag.
 * @level: enum log_level
 * @fmt:   printf format, no trailing newline needed
 *
 * Lines from different threads never interleave.
 */
void log_msg(int level, const char *fmt, ...)
{
	static const char *const tag[] = { "error", "warn", "info", "debug" };
	char ts[32];
	struct tm tm;
	time_t t;
	va_list ap;
	int saved = errno;

	if (level > g_log_level)
		return;
	t = time(NULL);
	gmtime_r(&t, &tm);
	strftime(ts, sizeof(ts), "%H:%M:%S", &tm);
	pthread_mutex_lock(&log_lock);
	fprintf(stderr, "%s [%s] ", ts, tag[level & 3]);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	pthread_mutex_unlock(&log_lock);
	errno = saved;
}

void die(const char *fmt, ...)
{
	va_list ap;

	fputs("dnsfast: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static void __noreturn oom(size_t n)
{
	die("out of memory (%zu bytes)", n);
}

void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);

	if (!p)
		oom(n);
	return p;
}

void *xcalloc(size_t nmemb, size_t n)
{
	void *p = calloc(nmemb ? nmemb : 1, n ? n : 1);

	if (!p)
		oom(nmemb * n);
	return p;
}

void *xrealloc(void *p, size_t n)
{
	p = realloc(p, n ? n : 1);
	if (!p)
		oom(n);
	return p;
}

void *xaligned_alloc(size_t align, size_t n)
{
	void *p = NULL;

	if (posix_memalign(&p, align, ALIGN_UP(n ? n : 1, align)))
		oom(n);
	memset(p, 0, ALIGN_UP(n ? n : 1, align));
	return p;
}

char *xstrdup(const char *s)
{
	char *p = strdup(s);

	if (!p)
		oom(strlen(s));
	return p;
}

/* SplitMix64, the recommended seeder for the xoshiro family. */
static uint64_t splitmix64(uint64_t *x)
{
	uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

void rng_seed(struct rng *r, uint64_t seed)
{
	for (int i = 0; i < 4; i++)
		r->s[i] = splitmix64(&seed);
}

/** rng_seed_random() - seed from getrandom(2), time as a last resort. */
void rng_seed_random(struct rng *r)
{
	uint64_t seed;

	if (getrandom(&seed, sizeof(seed), 0) != sizeof(seed))
		seed = now_ns() ^ ((uint64_t)getpid() << 32);
	rng_seed(r, seed);
}
