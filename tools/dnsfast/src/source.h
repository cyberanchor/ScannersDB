/* SPDX-License-Identifier: MIT */
/*
 * source.h - task sources and the line reader they share.
 */
#ifndef DNSFAST_SOURCE_H
#define DNSFAST_SOURCE_H

#include "compat.h"
#include "cidr.h"

struct source;
struct task;

/**
 * struct lreader - line reader over mmap(2) (regular files) or read(2).
 *
 * Lines are returned without the terminator and without a trailing '\r'.
 * The returned pointer is valid until the next call. Lines longer than
 * LR_MAX_LINE are skipped and counted. With @interruptible set (sources
 * read by the engine's producer thread) a pending stop request ends the
 * input instead of blocking in read(2) on a pipe or terminal.
 */
#define LR_MAX_LINE	8192

struct lreader {
	int fd;
	bool own_fd;
	const char *map;
	size_t size, pos;
	char *buf;
	size_t blen, bpos;
	bool eof;
	bool interruptible;
	uint64_t lines, too_long;
	const char *path;
};

int lr_open(struct lreader *lr, const char *path);
int lr_next(struct lreader *lr, const char **line, size_t *len);
void lr_close(struct lreader *lr);
const char *tok_first(const char *s, size_t len, size_t *tl);
const char *tok_next(const char *s, size_t len, const char *after, size_t *tl);

#define MAX_TYPES 16

struct source *src_names(const char *path, const uint16_t *types, int nt,
			 uint64_t skip);
struct source *src_brute(const char *wordlist, char **domains, int nd,
			 const uint16_t *types, int nt, uint64_t skip);
struct source *src_pattern(const char *fmt, uint64_t start, uint64_t end,
			   const uint16_t *types, int nt, uint64_t skip);
int pattern_check(const char *fmt, char *err, size_t errlen);

/*
 * A srvset_fn returns a server set id, possibly with these flags: the /24
 * of @ip is NXDOMAIN, so the address needs no query (NXCUT), or it is
 * asked anyway as a check of that (AUDIT); the /24 has no working server,
 * so the address is lost without a query (LAMECUT) or asked as a check
 * (LAMEAUDIT).
 */
#define SRVSET_ID_MASK		0x0fffffffu
#define SRVSET_F_NXCUT		0x80000000u
#define SRVSET_F_AUDIT		0x40000000u
#define SRVSET_F_LAMECUT	0x20000000u
#define SRVSET_F_LAMEAUDIT	0x10000000u
typedef uint32_t (*srvset_fn)(void *ctx, uint32_t ip);
struct source *src_ptr(const struct cidr_set *set, uint64_t seed,
		       bool shuffle, srvset_fn fn, void *ctx, uint64_t skip);
struct source *src_list(struct task *tasks, size_t n);

uint64_t src_bad_lines(struct source *s);

#endif /* DNSFAST_SOURCE_H */
