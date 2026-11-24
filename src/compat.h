/* SPDX-License-Identifier: MIT */
/*
 * compat.h - common macros, intrusive lists, time and logging helpers.
 *
 * Everything in here is header-only and has no dependency other than libc.
 * The style follows the Linux kernel: intrusive doubly linked lists with
 * container_of(), READ_ONCE()/WRITE_ONCE() for racy-but-intentional loads,
 * acquire/release helpers for publication, and likely()/unlikely() hints on
 * the hot path.
 */
#ifndef DNSFAST_COMPAT_H
#define DNSFAST_COMPAT_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DNSFAST_VERSION "1.1.0"
#ifndef DNSFAST_BUILD
#define DNSFAST_BUILD "custom"
#endif

#define likely(x)	__builtin_expect(!!(x), 1)
#define unlikely(x)	__builtin_expect(!!(x), 0)

#define CACHELINE	64
#define __cacheline_aligned __attribute__((aligned(CACHELINE)))
#define __unused	__attribute__((unused))
#define __printf(a, b)	__attribute__((format(printf, a, b)))
#define __noreturn	__attribute__((noreturn))

#define ARRAY_SIZE(a)	(sizeof(a) / sizeof((a)[0]))
#define MIN(a, b)	((a) < (b) ? (a) : (b))
#define MAX(a, b)	((a) > (b) ? (a) : (b))
#define ALIGN_UP(x, a)	(((x) + ((a) - 1)) & ~((__typeof__(x))(a) - 1))

#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))

/* Relaxed atomic accesses: the value may race, but the access is never torn. */
#define READ_ONCE(x)		__atomic_load_n(&(x), __ATOMIC_RELAXED)
#define WRITE_ONCE(x, v)	__atomic_store_n(&(x), (v), __ATOMIC_RELAXED)
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v)	__atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define smp_mb()		__atomic_thread_fence(__ATOMIC_SEQ_CST)

#define NSEC_PER_SEC	1000000000ULL
#define NSEC_PER_MSEC	1000000ULL
#define NSEC_PER_USEC	1000ULL

/**
 * now_ns() - monotonic clock in nanoseconds.
 *
 * CLOCK_MONOTONIC is served by the vDSO, so this is a ~20 ns call without a
 * syscall. RDTSC is deliberately not used: on a VM the TSC may be unstable
 * or trapped, and the engine only needs millisecond precision.
 *
 * Return: nanoseconds since an arbitrary fixed point.
 */
static inline uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * NSEC_PER_SEC + (uint64_t)ts.tv_nsec;
}

/**
 * wall_ns() - realtime clock in nanoseconds (for timestamps in output only).
 *
 * Return: nanoseconds since the Unix epoch.
 */
static inline uint64_t wall_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * NSEC_PER_SEC + (uint64_t)ts.tv_nsec;
}

/* ---------------------------------------------------------------------- */
/* Intrusive doubly linked list (same semantics as <linux/list.h>).        */
/* ---------------------------------------------------------------------- */

struct list_head {
	struct list_head *next, *prev;
};

#define LIST_HEAD_INIT(name) { &(name), &(name) }

static inline void INIT_LIST_HEAD(struct list_head *h)
{
	h->next = h;
	h->prev = h;
}

static inline void __list_add(struct list_head *n, struct list_head *prev,
			      struct list_head *next)
{
	next->prev = n;
	n->next = next;
	n->prev = prev;
	prev->next = n;
}

/** list_add() - insert @n right after @h (stack order). */
static inline void list_add(struct list_head *n, struct list_head *h)
{
	__list_add(n, h, h->next);
}

/** list_add_tail() - insert @n right before @h (queue order). */
static inline void list_add_tail(struct list_head *n, struct list_head *h)
{
	__list_add(n, h->prev, h);
}

/** list_del_init() - unlink @e and make it an empty list again. */
static inline void list_del_init(struct list_head *e)
{
	e->next->prev = e->prev;
	e->prev->next = e->next;
	INIT_LIST_HEAD(e);
}

static inline bool list_empty(const struct list_head *h)
{
	return h->next == h;
}

#define list_entry(ptr, type, member) container_of(ptr, type, member)
#define list_first_entry(h, type, member) list_entry((h)->next, type, member)

/* ---------------------------------------------------------------------- */
/* Logging                                                                */
/* ---------------------------------------------------------------------- */

enum log_level { LOG_ERR = 0, LOG_WARN = 1, LOG_INFO = 2, LOG_DEBUG = 3 };

extern int g_log_level;

void log_msg(int level, const char *fmt, ...) __printf(2, 3);

#define pr_err(...)	log_msg(LOG_ERR, __VA_ARGS__)
#define pr_warn(...)	log_msg(LOG_WARN, __VA_ARGS__)
#define pr_info(...)	log_msg(LOG_INFO, __VA_ARGS__)
#define pr_debug(...)	do { if (unlikely(g_log_level >= LOG_DEBUG)) \
				log_msg(LOG_DEBUG, __VA_ARGS__); } while (0)

void die(const char *fmt, ...) __printf(1, 2) __noreturn;

/* ---------------------------------------------------------------------- */
/* Allocation helpers: the program cannot do anything useful without      */
/* memory, so allocation failure is fatal and reported once.              */
/* ---------------------------------------------------------------------- */

void *xmalloc(size_t n);
void *xcalloc(size_t nmemb, size_t n);
void *xrealloc(void *p, size_t n);
void *xaligned_alloc(size_t align, size_t n);
char *xstrdup(const char *s);

/**
 * fnv1a64() - FNV-1a 64-bit hash, used for configuration fingerprints.
 * @h: running hash (start with FNV1A64_INIT)
 * @p: data
 * @n: length of @p
 *
 * Return: updated hash.
 */
#define FNV1A64_INIT 0xcbf29ce484222325ULL
static inline uint64_t fnv1a64(uint64_t h, const void *p, size_t n)
{
	const uint8_t *s = p;

	while (n--) {
		h ^= *s++;
		h *= 0x100000001b3ULL;
	}
	return h;
}

/**
 * struct rng - xoshiro256** pseudo random generator, one per thread.
 * @s: state, seeded from getrandom(2)
 *
 * Not cryptographic. Used for transaction ids, probe labels and the address
 * shuffle. The transaction id is not a security boundary on its own: every
 * reply is also matched on source address, port and the full question.
 */
struct rng {
	uint64_t s[4];
};

void rng_seed(struct rng *r, uint64_t seed);
void rng_seed_random(struct rng *r);

static inline uint64_t rotl64(uint64_t x, int k)
{
	return (x << k) | (x >> (64 - k));
}

static inline uint64_t rng_next(struct rng *r)
{
	uint64_t *s = r->s;
	uint64_t res = rotl64(s[1] * 5, 7) * 9;
	uint64_t t = s[1] << 17;

	s[2] ^= s[0];
	s[3] ^= s[1];
	s[1] ^= s[2];
	s[0] ^= s[3];
	s[2] ^= t;
	s[3] = rotl64(s[3], 45);
	return res;
}

#endif /* DNSFAST_COMPAT_H */
