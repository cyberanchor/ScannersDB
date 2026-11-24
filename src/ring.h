/* SPDX-License-Identifier: MIT */
/*
 * ring.h - lock-free single-producer/single-consumer queues and a futex
 *          eventcount to sleep on them.
 *
 * The engine connects its threads only through these:
 *
 *   producer --spsc(task)--> worker[i] --bring(record)--> writer
 *
 * Each queue has exactly one writer and one reader, so no CAS is needed:
 * the producer owns @head, the consumer owns @tail, each on its own cache
 * line, and each side keeps a cached copy of the other index so that the
 * shared line is only touched when the cached view says "full" or "empty"
 * (the DPDK/Linux kfifo scheme). Publication is a store-release of the
 * index after the payload is written; the other side reads it with a
 * load-acquire.
 *
 * Nobody spins: when a thread runs out of work it sleeps on an eventcount
 * (futex). On a 1-vCPU machine spinning would steal the very CPU the other
 * side needs to make progress.
 */
#ifndef DNSFAST_RING_H
#define DNSFAST_RING_H

#include "compat.h"

#include <limits.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ---------------------------------------------------------------------- */
/* Eventcount                                                             */
/* ---------------------------------------------------------------------- */

/**
 * struct eventcount - "sleep until something changed" for lock-free queues.
 * @seq:     bumped by every notify that may have a sleeper
 * @waiters: threads between ec_prepare() and the end of ec_wait()
 *
 * Protocol (no lost wake-ups):
 *
 *   waiter:  key = ec_prepare(ec);	// waiters++ (full barrier), read seq
 *            if (condition) { ec_cancel(ec); return; }
 *            ec_wait(ec, key, ms);	// futex sleeps only if seq == key
 *
 *   waker:   publish(); ec_notify(ec);	// full barrier, then if waiters:
 *					// seq++ and FUTEX_WAKE
 *
 * If the waker reads waiters == 0, its publish is ordered before the
 * waiter's increment, so the waiter's re-check sees the new data. If it
 * reads waiters > 0 it bumps seq, so a waiter that already read the old key
 * either fails the futex compare or is woken.
 */
struct eventcount {
	uint32_t seq;
	uint32_t waiters;
} __cacheline_aligned;

static inline long sys_futex(uint32_t *uaddr, int op, uint32_t val,
			     const struct timespec *ts)
{
	return syscall(SYS_futex, uaddr, op, val, ts, NULL, 0);
}

static inline void ec_init(struct eventcount *ec)
{
	ec->seq = 0;
	ec->waiters = 0;
}

static inline uint32_t ec_prepare(struct eventcount *ec)
{
	__atomic_fetch_add(&ec->waiters, 1, __ATOMIC_SEQ_CST);
	return __atomic_load_n(&ec->seq, __ATOMIC_SEQ_CST);
}

static inline void ec_cancel(struct eventcount *ec)
{
	__atomic_fetch_sub(&ec->waiters, 1, __ATOMIC_RELAXED);
}

/**
 * ec_wait() - sleep until notified, @ms elapsed, or a signal arrives.
 * @ec:  eventcount
 * @key: value returned by ec_prepare()
 * @ms:  timeout in milliseconds (< 0: no timeout)
 *
 * Spurious returns are allowed; callers always re-check their condition.
 */
static inline void ec_wait(struct eventcount *ec, uint32_t key, int ms)
{
	struct timespec ts, *tp = NULL;

	if (ms >= 0) {
		ts.tv_sec = ms / 1000;
		ts.tv_nsec = (long)(ms % 1000) * 1000000L;
		tp = &ts;
	}
	if (__atomic_load_n(&ec->seq, __ATOMIC_ACQUIRE) == key)
		sys_futex(&ec->seq, FUTEX_WAIT_PRIVATE, key, tp);
	__atomic_fetch_sub(&ec->waiters, 1, __ATOMIC_RELAXED);
}

/**
 * ec_notify() - wake every sleeper; costs one MFENCE when nobody sleeps.
 *
 * ThreadSanitizer does not model stand-alone fences, so its build uses a
 * seq_cst read-modify-write of @waiters instead: the same ordering, but a
 * write to the shared line, which is why the release build keeps MFENCE.
 */
static inline void ec_notify(struct eventcount *ec)
{
#if defined(__SANITIZE_THREAD__)
	if (__atomic_fetch_add(&ec->waiters, 0, __ATOMIC_SEQ_CST)) {
#else
	smp_mb();
	if (__atomic_load_n(&ec->waiters, __ATOMIC_RELAXED)) {
#endif
		__atomic_fetch_add(&ec->seq, 1, __ATOMIC_SEQ_CST);
		sys_futex(&ec->seq, FUTEX_WAKE_PRIVATE, INT_MAX, NULL);
	}
}

/* ---------------------------------------------------------------------- */
/* SPSC ring of fixed-size elements, zero copy (reserve/commit)           */
/* ---------------------------------------------------------------------- */

/**
 * struct spsc - bounded SPSC ring of @esize-byte elements.
 * @head:       next slot the producer writes (producer-owned)
 * @tail_cache: producer's last view of @tail
 * @tail:       next slot the consumer reads (consumer-owned)
 * @head_cache: consumer's last view of @head
 * @mask:       capacity - 1 (capacity is a power of two)
 * @esize:      element size in bytes
 * @buf:        capacity * esize bytes plus ARCH_OVERREAD slack
 *
 * Indices run freely and wrap through @mask, so "full" is
 * head - tail == capacity without a wasted slot.
 */
struct spsc {
	uint64_t head;
	uint64_t tail_cache;
	char __pad0[CACHELINE - 16];
	uint64_t tail;
	uint64_t head_cache;
	char __pad1[CACHELINE - 16];
	uint64_t mask;
	size_t esize;
	uint8_t *buf;
} __cacheline_aligned;

void spsc_init(struct spsc *r, size_t capacity, size_t esize);
void spsc_free(struct spsc *r);

/**
 * spsc_reserve() - contiguous free slots for the producer.
 * @r:   ring
 * @max: wanted number of slots
 * @n:   out: number of slots granted (0 when full)
 *
 * The run never wraps, so the producer can fill it with plain stores.
 *
 * Return: pointer to the first slot.
 */
static inline void *spsc_reserve(struct spsc *r, size_t max, size_t *n)
{
	uint64_t cap = r->mask + 1, head = r->head;
	uint64_t free = cap - (head - r->tail_cache);

	if (free < max) {
		r->tail_cache = smp_load_acquire(&r->tail);
		free = cap - (head - r->tail_cache);
	}
	size_t to_end = cap - (head & r->mask);

	*n = MIN(MIN(free, max), to_end);
	return r->buf + (head & r->mask) * r->esize;
}

/** spsc_commit() - publish @n slots obtained from spsc_reserve(). */
static inline void spsc_commit(struct spsc *r, size_t n)
{
	smp_store_release(&r->head, r->head + n);
}

/**
 * spsc_peek() - contiguous filled slots for the consumer.
 * @r:   ring
 * @max: wanted number of slots
 * @n:   out: number of readable slots (0 when empty)
 *
 * Return: pointer to the first readable slot.
 */
static inline void *spsc_peek(struct spsc *r, size_t max, size_t *n)
{
	uint64_t cap = r->mask + 1, tail = r->tail;
	uint64_t avail = r->head_cache - tail;

	if (avail < max) {
		r->head_cache = smp_load_acquire(&r->head);
		avail = r->head_cache - tail;
	}
	size_t to_end = cap - (tail & r->mask);

	*n = MIN(MIN(avail, max), to_end);
	return r->buf + (tail & r->mask) * r->esize;
}

/** spsc_release() - give @n consumed slots back to the producer. */
static inline void spsc_release(struct spsc *r, size_t n)
{
	smp_store_release(&r->tail, r->tail + n);
}

/** spsc_count() - approximate fill level, safe from any thread. */
static inline uint64_t spsc_count(struct spsc *r)
{
	return smp_load_acquire(&r->head) - smp_load_acquire(&r->tail);
}

/* ---------------------------------------------------------------------- */
/* SPSC byte ring for variable-length records                             */
/* ---------------------------------------------------------------------- */

/**
 * struct brec - header of a byte-ring record, 8-byte aligned.
 * @len:  payload length (not including the header)
 * @kind: BREC_PAD for the filler at the end of the buffer, else user data
 */
struct brec {
	uint32_t len;
	uint32_t kind;
};

#define BREC_PAD	0xffffffffu

/**
 * struct bring - SPSC ring of variable-length records (perf-buffer style).
 *
 * A record never wraps: when it does not fit before the end of the buffer
 * the producer writes a BREC_PAD record over the remainder and starts at
 * offset 0. Capacity is a power of two; records are at most capacity / 4.
 */
struct bring {
	uint64_t head;
	uint64_t tail_cache;
	uint64_t pend;
	char __pad0[CACHELINE - 24];
	uint64_t tail;
	char __pad1[CACHELINE - 8];
	uint64_t mask;
	uint8_t *buf;
} __cacheline_aligned;

void bring_init(struct bring *r, size_t capacity);
void bring_free(struct bring *r);
void *bring_reserve(struct bring *r, uint32_t len, uint32_t kind);
void bring_commit(struct bring *r);
const struct brec *bring_peek(struct bring *r);
void bring_release(struct bring *r);

/** bring_empty() - true when the consumer has nothing to read. */
static inline bool bring_empty(struct bring *r)
{
	return smp_load_acquire(&r->head) == r->tail;
}

/** bring_max_record() - largest payload a ring of this size accepts. */
static inline size_t bring_max_record(const struct bring *r)
{
	return (r->mask + 1) / 4 - sizeof(struct brec);
}

#endif /* DNSFAST_RING_H */
