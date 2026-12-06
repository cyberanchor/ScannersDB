// SPDX-License-Identifier: MIT
/*
 * ring.c - out-of-line parts of the SPSC rings (setup and the byte ring).
 */
#include "ring.h"
#include "arch.h"

static uint64_t roundup_pow2(uint64_t x)
{
	uint64_t p = 1;

	while (p < x)
		p <<= 1;
	return p;
}

/**
 * spsc_init() - allocate a ring.
 * @r:        ring
 * @capacity: minimum number of elements (rounded up to a power of two)
 * @esize:    element size
 */
void spsc_init(struct spsc *r, size_t capacity, size_t esize)
{
	uint64_t cap = roundup_pow2(MAX(capacity, 2));

	memset(r, 0, sizeof(*r));
	r->mask = cap - 1;
	r->esize = esize;
	r->buf = xaligned_alloc(CACHELINE,
				ALIGN_UP(cap * esize + ARCH_OVERREAD, CACHELINE));
}

void spsc_free(struct spsc *r)
{
	free(r->buf);
	r->buf = NULL;
}

/**
 * bring_init() - allocate a byte ring.
 * @r:        ring
 * @capacity: bytes (rounded up to a power of two, at least 4 KiB)
 */
void bring_init(struct bring *r, size_t capacity)
{
	uint64_t cap = roundup_pow2(MAX(capacity, 4096));

	memset(r, 0, sizeof(*r));
	r->mask = cap - 1;
	r->buf = xaligned_alloc(CACHELINE, cap);
}

void bring_free(struct bring *r)
{
	free(r->buf);
	r->buf = NULL;
}

/**
 * bring_reserve() - room for one record of @len payload bytes.
 * @r:    ring
 * @len:  payload length, at most bring_max_record()
 * @kind: record kind stored in the header
 *
 * Only one reservation may be open at a time; bring_commit() publishes it.
 *
 * Return: pointer to the payload, or NULL if the ring is too full right now.
 */
void *bring_reserve(struct bring *r, uint32_t len, uint32_t kind)
{
	uint64_t cap = r->mask + 1;
	uint64_t total = ALIGN_UP((uint64_t)sizeof(struct brec) + len, 8);
	uint64_t head = r->head, off = head & r->mask, to_end = cap - off;
	uint64_t need = total > to_end ? to_end + total : total;
	struct brec *h;

	if (len > bring_max_record(r))
		return NULL;
	if (cap - (head - r->tail_cache) < need) {
		r->tail_cache = smp_load_acquire(&r->tail);
		if (cap - (head - r->tail_cache) < need)
			return NULL;
	}
	if (total > to_end) {
		h = (struct brec *)(r->buf + off);
		h->len = (uint32_t)(to_end - sizeof(*h));
		h->kind = BREC_PAD;
		head += to_end;
		off = 0;
	}
	h = (struct brec *)(r->buf + off);
	h->len = len;
	h->kind = kind;
	r->pend = head + total;
	return h + 1;
}

/** bring_commit() - publish the record from the last bring_reserve(). */
void bring_commit(struct bring *r)
{
	smp_store_release(&r->head, r->pend);
}

/**
 * bring_peek() - oldest unread record, skipping padding.
 * @r: ring
 *
 * Return: header (payload follows it), or NULL when empty.
 */
const struct brec *bring_peek(struct bring *r)
{
	for (;;) {
		uint64_t tail = r->tail;
		const struct brec *h;

		if (smp_load_acquire(&r->head) == tail)
			return NULL;
		h = (const struct brec *)(r->buf + (tail & r->mask));
		if (h->kind != BREC_PAD)
			return h;
		smp_store_release(&r->tail, tail + sizeof(*h) + h->len);
	}
}

/** bring_release() - consume the record returned by bring_peek(). */
void bring_release(struct bring *r)
{
	const struct brec *h = (const struct brec *)(r->buf + (r->tail & r->mask));

	smp_store_release(&r->tail,
			  r->tail + ALIGN_UP((uint64_t)sizeof(*h) + h->len, 8));
}
