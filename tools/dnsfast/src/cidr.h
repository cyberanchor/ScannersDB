/* SPDX-License-Identifier: MIT */
/*
 * cidr.h - IPv4 range sets: parse, merge, subtract, index, aggregate, and
 *          a seeded permutation of [0, n) that needs no memory.
 */
#ifndef DNSFAST_CIDR_H
#define DNSFAST_CIDR_H

#include "compat.h"

/** struct range - inclusive [lo, hi], host byte order. */
struct range {
	uint32_t lo, hi;
};

/**
 * struct cidr_set - a set of ranges.
 * @r:     ranges (sorted and disjoint after cidr_normalize())
 * @cum:   cum[i] = addresses in r[0..i), built by cidr_index_build()
 * @total: number of addresses
 */
struct cidr_set {
	struct range *r;
	size_t n, cap;
	uint64_t *cum;
	uint64_t total;
};

void cidr_init(struct cidr_set *s);
void cidr_free(struct cidr_set *s);
int cidr_parse(const char *txt, size_t len, struct range *out);
void cidr_add(struct cidr_set *s, uint32_t lo, uint32_t hi);
int cidr_load(struct cidr_set *s, const char *path, uint64_t *bad);
void cidr_normalize(struct cidr_set *s);
void cidr_subtract(struct cidr_set *s, const struct cidr_set *ex);
void cidr_index_build(struct cidr_set *s);
uint32_t cidr_at(const struct cidr_set *s, uint64_t i);

typedef void (*cidr_cb)(uint32_t base, int plen, void *ctx);
void cidr_aggregate_range(uint32_t lo, uint32_t hi, cidr_cb cb, void *ctx);

/**
 * struct perm - keyed bijection on [0, 2^k), restricted to [0, n) by
 *               cycle walking.
 *
 * Three rounds of "multiply by an odd constant, add, xorshift" modulo 2^k.
 * Each step is invertible, so the composition is a permutation; values
 * that land in [n, 2^k) are pushed through again until they fall inside,
 * which still yields a permutation of [0, n) (at most ~2 steps on average
 * because 2^k < 2n). Unlike a shuffled array it costs O(1) memory and gives
 * the i-th element directly, which is exactly what resume needs.
 */
struct perm {
	uint64_t n, mask;
	uint64_t a[3], c[3];
	int sh;
	bool identity;
};

void perm_init(struct perm *p, uint64_t n, uint64_t seed, bool shuffle);

static inline uint64_t perm_round(const struct perm *p, uint64_t x)
{
	for (int r = 0; r < 3; r++) {
		x = (x * p->a[r] + p->c[r]) & p->mask;
		x ^= x >> p->sh;
	}
	return x;
}

static inline uint64_t perm_at(const struct perm *p, uint64_t i)
{
	if (p->identity)
		return i;
	do {
		i = perm_round(p, i);
	} while (i >= p->n);
	return i;
}

#endif /* DNSFAST_CIDR_H */
