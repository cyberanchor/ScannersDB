// SPDX-License-Identifier: MIT
/*
 * cidr.c - IPv4 range sets.
 */
#include "cidr.h"
#include "dns.h"
#include "source.h"

#include <errno.h>

void cidr_init(struct cidr_set *s)
{
	memset(s, 0, sizeof(*s));
}

void cidr_free(struct cidr_set *s)
{
	free(s->r);
	free(s->cum);
	memset(s, 0, sizeof(*s));
}

/**
 * cidr_parse() - "a.b.c.d", "a.b.c.d/len" or "a.b.c.d-e.f.g.h".
 * @txt: text (one token)
 * @len: its length
 * @out: range
 *
 * Host bits of a prefix are ignored (10.0.0.7/24 means 10.0.0.0/24), the
 * way routers and mapcidr read it.
 *
 * Return: 0 or -1.
 */
int cidr_parse(const char *txt, size_t len, struct range *out)
{
	const char *slash = memchr(txt, '/', len), *dash = memchr(txt, '-', len);
	uint32_t a, b;

	if (slash) {
		size_t al = (size_t)(slash - txt), pl = len - al - 1;
		unsigned plen = 0;

		if (ip4_parse(txt, al, &a) || pl == 0 || pl > 2)
			return -1;
		for (size_t i = 0; i < pl; i++) {
			if (slash[1 + i] < '0' || slash[1 + i] > '9')
				return -1;
			plen = plen * 10 + (unsigned)(slash[1 + i] - '0');
		}
		if (plen > 32)
			return -1;
		uint32_t mask = plen ? ~0u << (32 - plen) : 0;

		out->lo = a & mask;
		out->hi = out->lo | ~mask;
		return 0;
	}
	if (dash) {
		size_t al = (size_t)(dash - txt);

		if (ip4_parse(txt, al, &a) || ip4_parse(dash + 1, len - al - 1, &b) ||
		    a > b)
			return -1;
		out->lo = a;
		out->hi = b;
		return 0;
	}
	if (ip4_parse(txt, len, &a))
		return -1;
	out->lo = out->hi = a;
	return 0;
}

void cidr_add(struct cidr_set *s, uint32_t lo, uint32_t hi)
{
	if (s->n == s->cap) {
		s->cap = s->cap ? s->cap * 2 : 64;
		s->r = xrealloc(s->r, s->cap * sizeof(*s->r));
	}
	s->r[s->n].lo = lo;
	s->r[s->n].hi = hi;
	s->n++;
}

/**
 * cidr_load() - add every range of a file (first token per line).
 * @s:    set
 * @path: file, "-" for stdin
 * @bad:  out: number of lines that did not parse
 *
 * Blank lines and '#' comments are skipped; extra columns are ignored, so
 * a lost file ("ip<TAB>reason") can be fed back directly.
 *
 * Return: number of ranges added, or -1 if the file cannot be read.
 */
int cidr_load(struct cidr_set *s, const char *path, uint64_t *bad)
{
	struct lreader lr;
	const char *line;
	size_t len;
	int n = 0, r;

	if (lr_open(&lr, path))
		return -1;
	while ((r = lr_next(&lr, &line, &len)) > 0) {
		struct range rg;
		size_t tl;

		line = tok_first(line, len, &tl);
		if (!tl || *line == '#')
			continue;
		if (cidr_parse(line, tl, &rg)) {
			if ((*bad)++ < 5)
				pr_warn("%s: cannot parse '%.*s'", path, (int)MIN(tl, 64),
					line);
			continue;
		}
		cidr_add(s, rg.lo, rg.hi);
		n++;
	}
	lr_close(&lr);
	return r < 0 ? -1 : n;
}

static int cmp_range(const void *a, const void *b)
{
	const struct range *x = a, *y = b;

	if (x->lo != y->lo)
		return x->lo < y->lo ? -1 : 1;
	return x->hi < y->hi ? -1 : x->hi > y->hi;
}

/** cidr_normalize() - sort, and merge overlapping or adjacent ranges. */
void cidr_normalize(struct cidr_set *s)
{
	size_t o = 0;

	if (!s->n)
		return;
	qsort(s->r, s->n, sizeof(*s->r), cmp_range);
	for (size_t i = 1; i < s->n; i++) {
		struct range *cur = &s->r[o];

		if ((uint64_t)s->r[i].lo <= (uint64_t)cur->hi + 1) {
			if (s->r[i].hi > cur->hi)
				cur->hi = s->r[i].hi;
		} else {
			s->r[++o] = s->r[i];
		}
	}
	s->n = o + 1;
}

/**
 * cidr_subtract() - remove @ex from @s (both normalized).
 * @s:  set, normalized again on return
 * @ex: ranges to remove
 */
void cidr_subtract(struct cidr_set *s, const struct cidr_set *ex)
{
	struct cidr_set out;
	size_t j = 0;

	cidr_init(&out);
	for (size_t i = 0; i < s->n; i++) {
		uint64_t lo = s->r[i].lo, hi = s->r[i].hi;

		while (j < ex->n && ex->r[j].hi < lo)
			j++;
		for (size_t k = j; k < ex->n && ex->r[k].lo <= hi && lo <= hi; k++) {
			if (ex->r[k].lo > lo)
				cidr_add(&out, (uint32_t)lo, ex->r[k].lo - 1);
			lo = (uint64_t)ex->r[k].hi + 1;
		}
		if (lo <= hi)
			cidr_add(&out, (uint32_t)lo, (uint32_t)hi);
	}
	free(s->r);
	free(s->cum);
	*s = out;
}

/** cidr_index_build() - prefix sums for cidr_at(). */
void cidr_index_build(struct cidr_set *s)
{
	uint64_t t = 0;

	free(s->cum);
	s->cum = xmalloc((s->n + 1) * sizeof(*s->cum));
	for (size_t i = 0; i < s->n; i++) {
		s->cum[i] = t;
		t += (uint64_t)s->r[i].hi - s->r[i].lo + 1;
	}
	s->cum[s->n] = t;
	s->total = t;
}

/**
 * cidr_at() - the @i-th address of the set (binary search, O(log n)).
 * @s: indexed set
 * @i: index < s->total
 */
uint32_t cidr_at(const struct cidr_set *s, uint64_t i)
{
	size_t lo = 0, hi = s->n;

	while (hi - lo > 1) {
		size_t mid = (lo + hi) / 2;

		if (s->cum[mid] <= i)
			lo = mid;
		else
			hi = mid;
	}
	return s->r[lo].lo + (uint32_t)(i - s->cum[lo]);
}

/**
 * cidr_aggregate_range() - minimal list of prefixes covering [lo, hi].
 * @lo:  first address
 * @hi:  last address
 * @cb:  called with each prefix, in address order
 * @ctx: passed to @cb
 */
void cidr_aggregate_range(uint32_t lo, uint32_t hi, cidr_cb cb, void *ctx)
{
	uint64_t cur = lo, end = (uint64_t)hi + 1;

	while (cur < end) {
		uint64_t align = cur ? (cur & -cur) : (1ULL << 32);
		uint64_t span = end - cur, size = align;
		int bits = 0;

		while (size > span)
			size >>= 1;
		while ((1ULL << bits) < size)
			bits++;
		cb((uint32_t)cur, 32 - bits, ctx);
		cur += size;
	}
}

/**
 * perm_init() - set up the permutation of [0, n).
 * @p:       permutation
 * @n:       domain size
 * @seed:    key; the same seed always gives the same order
 * @shuffle: false gives the identity (sequential order)
 */
void perm_init(struct perm *p, uint64_t n, uint64_t seed, bool shuffle)
{
	struct rng r;
	int k = 1;

	memset(p, 0, sizeof(*p));
	p->n = n;
	/* k = 1 (n = 2) is a valid keyed swap too; only n < 2 has one order */
	p->identity = !shuffle || n < 2;
	while (k < 63 && (1ULL << k) < n)
		k++;
	p->mask = (1ULL << k) - 1;
	p->sh = k / 2 + 1;
	rng_seed(&r, seed);
	for (int i = 0; i < 3; i++) {
		p->a[i] = (rng_next(&r) | 1) & p->mask;
		if (p->a[i] == 1 && k > 2)
			p->a[i] = 5;
		p->c[i] = rng_next(&r) & p->mask;
	}
}
