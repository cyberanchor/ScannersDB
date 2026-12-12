// SPDX-License-Identifier: MIT
/*
 * source.c - task sources.
 *
 * Unit numbering is the contract with the checkpoint: a unit is one valid
 * input record (a name line, a word x domain pair, a counter value, an
 * address). Invalid records do not get a number, so skipping N units on
 * resume walks the same input and lands on the same record.
 */
#include "source.h"
#include "engine.h"

#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------------------------------------------------------------- */
/* Line reader                                                            */
/* ---------------------------------------------------------------------- */

#define LR_BUF	(1u << 20)

/**
 * lr_open() - open @path ("-" = stdin) for line reading.
 * @lr:   reader
 * @path: file
 *
 * Regular files are mapped read-only with MADV_SEQUENTIAL, so the kernel
 * reads ahead and drops pages behind; nothing is copied.
 *
 * Return: 0 or -1 (logged).
 */
int lr_open(struct lreader *lr, const char *path)
{
	struct stat st;

	memset(lr, 0, sizeof(*lr));
	lr->path = path;
	if (strcmp(path, "-") == 0) {
		lr->fd = STDIN_FILENO;
	} else {
		lr->fd = open(path, O_RDONLY | O_CLOEXEC);
		if (lr->fd < 0) {
			pr_err("%s: %s", path, strerror(errno));
			return -1;
		}
		lr->own_fd = true;
	}
	if (fstat(lr->fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
		void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE,
			       lr->fd, 0);

		if (m != MAP_FAILED) {
			madvise(m, (size_t)st.st_size, MADV_SEQUENTIAL);
			lr->map = m;
			lr->size = (size_t)st.st_size;
			return 0;
		}
	}
	lr->buf = xmalloc(LR_BUF);
	return 0;
}

static int lr_emit(struct lreader *lr, const char *p, size_t n,
		   const char **line, size_t *len)
{
	if (n && p[n - 1] == '\r')
		n--;
	lr->lines++;
	*line = p;
	*len = n;
	return 1;
}

/**
 * lr_next() - next line.
 * @lr:   reader
 * @line: out: start of the line
 * @len:  out: its length
 *
 * Return: 1, 0 at end of input, -1 on a read error.
 */
int lr_next(struct lreader *lr, const char **line, size_t *len)
{
	if (lr->map) {
		while (lr->pos < lr->size) {
			const char *p = lr->map + lr->pos;
			const char *nl = memchr(p, '\n', lr->size - lr->pos);
			size_t n = nl ? (size_t)(nl - p) : lr->size - lr->pos;

			lr->pos += n + (nl ? 1 : 0);
			if (n > LR_MAX_LINE) {
				lr->too_long++;
				continue;
			}
			return lr_emit(lr, p, n, line, len);
		}
		return 0;
	}
	for (;;) {
		char *p = lr->buf + lr->bpos;
		char *nl = memchr(p, '\n', lr->blen - lr->bpos);
		ssize_t r;

		if (nl) {
			size_t n = (size_t)(nl - p);

			lr->bpos += n + 1;
			if (n > LR_MAX_LINE) {
				lr->too_long++;
				continue;
			}
			return lr_emit(lr, p, n, line, len);
		}
		if (lr->eof) {
			size_t n = lr->blen - lr->bpos;

			if (!n)
				return 0;
			lr->bpos = lr->blen;
			if (n > LR_MAX_LINE) {
				lr->too_long++;
				return 0;
			}
			return lr_emit(lr, p, n, line, len);
		}
		/* compact and refill */
		if (lr->bpos) {
			memmove(lr->buf, lr->buf + lr->bpos, lr->blen - lr->bpos);
			lr->blen -= lr->bpos;
			lr->bpos = 0;
		}
		if (lr->blen == LR_BUF) {
			lr->blen = 0;		/* one giant line: drop it */
			lr->too_long++;
		}
		/*
		 * The producer thread reads stdin with every signal blocked: a
		 * read(2) on a pipe or terminal that stays open would never
		 * return, and engine_run() would wait for the producer forever
		 * after Ctrl-C. Wait in slices and treat a stop as end of input.
		 */
		if (lr->interruptible) {
			struct pollfd pf = { .fd = lr->fd, .events = POLLIN };
			int pr;

			if (__atomic_load_n(&g_stop, __ATOMIC_RELAXED))
				return 0;
			pr = poll(&pf, 1, 100);
			if (pr == 0 || (pr < 0 && errno == EINTR))
				continue;	/* else read(2) reports any error */
		}
		r = read(lr->fd, lr->buf + lr->blen, LR_BUF - lr->blen);
		if (r < 0) {
			/*
			 * Readers on the main thread (cidr, ptr -i, wildcard -l,
			 * -d files) get EINTR from Ctrl-C: the signal handler is
			 * installed without SA_RESTART. A stop is a failure of
			 * this read, which main() reports as exit 130.
			 */
			if (errno == EINTR) {
				if (__atomic_load_n(&g_stop, __ATOMIC_RELAXED))
					return -1;
				continue;
			}
			pr_err("%s: read: %s", lr->path, strerror(errno));
			return -1;
		}
		if (r == 0)
			lr->eof = true;
		lr->blen += (size_t)r;
	}
}

void lr_close(struct lreader *lr)
{
	if (lr->too_long)
		pr_warn("%s: %llu lines longer than %d bytes skipped", lr->path,
			(unsigned long long)lr->too_long, LR_MAX_LINE);
	if (lr->map)
		munmap((void *)lr->map, lr->size);
	free(lr->buf);
	if (lr->own_fd)
		close(lr->fd);
	memset(lr, 0, sizeof(*lr));
}

static inline bool is_ws(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f';
}

/**
 * tok_first() - first whitespace separated token of a line.
 * @s:   line
 * @len: its length
 * @tl:  out: token length (0 if none)
 */
const char *tok_first(const char *s, size_t len, size_t *tl)
{
	size_t i = 0, j;

	while (i < len && is_ws(s[i]))
		i++;
	j = i;
	while (j < len && !is_ws(s[j]))
		j++;
	*tl = j - i;
	return s + i;
}

/** tok_next() - the token after the one ending at @after. */
const char *tok_next(const char *s, size_t len, const char *after, size_t *tl)
{
	size_t off = (size_t)(after - s);

	return tok_first(after, len - off, tl);
}

/* ---------------------------------------------------------------------- */
/* Common multi-type expansion                                            */
/* ---------------------------------------------------------------------- */

/*
 * Every name source produces units of one name x nt types. struct expand
 * keeps the current name and hands out one task per type.
 */
struct expand {
	uint16_t types[MAX_TYPES];
	int nt;
	uint16_t cur[MAX_TYPES];
	int cur_nt, sub;
	bool have;
	uint8_t wire[WIRE_BUF];
	int wlen;
	uint32_t tag;
	uint64_t unit, skip, bad, special;
};

/*
 * .onion and .localhost names are never sent (RFC 7686 2, RFC 6761 6.3):
 * skipped like invalid names, before they get a unit number, so resume
 * stays exact. Reported once when the source is destroyed.
 */
static bool expand_special(struct expand *x)
{
	if (!dns_wire_special(x->wire, (size_t)x->wlen))
		return false;
	x->special++;
	return true;
}

static void expand_report(const struct expand *x, const char *what)
{
	if (x->special)
		pr_warn("%s: %llu .onion/.localhost names not sent (RFC 7686, RFC 6761)",
			what, (unsigned long long)x->special);
}

static void expand_init(struct expand *x, const uint16_t *types, int nt,
			uint64_t skip)
{
	memset(x, 0, sizeof(*x));
	x->nt = MIN(nt, MAX_TYPES);
	memcpy(x->types, types, (size_t)x->nt * sizeof(*types));
	x->skip = skip;
}

/* Accept a new name; returns false when it is skipped for resume. */
static bool expand_take(struct expand *x, const uint16_t *override, int on)
{
	if (x->unit < x->skip) {
		x->unit++;
		return false;
	}
	if (on) {
		memcpy(x->cur, override, (size_t)on * sizeof(*override));
		x->cur_nt = on;
	} else {
		memcpy(x->cur, x->types, (size_t)x->nt * sizeof(*x->types));
		x->cur_nt = x->nt;
	}
	x->sub = 0;
	x->have = true;
	return true;
}

static void expand_emit(struct expand *x, struct task *t)
{
	memset(t, 0, offsetof(struct task, qname));
	t->unit = x->unit;
	t->qtype = x->cur[x->sub];
	t->nsub = (uint8_t)x->cur_nt;
	t->qlen = (uint8_t)x->wlen;
	t->tag = x->tag;
	memcpy(t->qname, x->wire, (size_t)x->wlen);
	if (++x->sub == x->cur_nt) {
		x->have = false;
		x->unit++;
	}
}

/* ---------------------------------------------------------------------- */
/* Names from a file: "name [TYPE] ..."                                   */
/* ---------------------------------------------------------------------- */

struct src_names {
	struct source base;
	struct lreader lr;
	struct expand x;
};

static int names_next(struct source *s, struct task *t)
{
	struct src_names *n = container_of(s, struct src_names, base);

	while (!n->x.have) {
		const char *line, *tok, *t2;
		size_t len, tl, t2l;
		uint16_t ov[1];
		int r, on = 0;

		r = lr_next(&n->lr, &line, &len);
		if (r <= 0)
			return r;
		tok = tok_first(line, len, &tl);
		if (!tl || *tok == '#')
			continue;
		n->x.wlen = name_to_wire(tok, tl, n->x.wire);
		if (n->x.wlen < 0) {
			if (n->x.bad++ < 5)
				pr_warn("%s:%llu: invalid name '%.*s'", n->lr.path,
					(unsigned long long)n->lr.lines,
					(int)MIN(tl, 80), tok);
			continue;
		}
		if (expand_special(&n->x))
			continue;
		t2 = tok_next(line, len, tok + tl, &t2l);
		if (t2l && t2l < 16) {
			char tb[16];
			int ty;

			memcpy(tb, t2, t2l);
			tb[t2l] = 0;
			ty = dns_type_parse(tb);
			if (ty > 0 && ty != DNS_T_OPT) {
				ov[0] = (uint16_t)ty;
				on = 1;
			} else if (isalpha((unsigned char)tb[0]) &&
				   strspn(tb, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") == t2l) {
				/*
				 * A word in the type column that is no type (a typo
				 * like AAA, or OPT): skip the line rather than ask
				 * for the -T types the user did not mean. Other
				 * columns (an address, a TTL) are ignored as before.
				 */
				if (n->x.bad++ < 5)
					pr_warn("%s:%llu: unknown record type '%s'", n->lr.path,
						(unsigned long long)n->lr.lines, tb);
				continue;
			}
		}
		expand_take(&n->x, ov, on);
	}
	expand_emit(&n->x, t);
	return 1;
}

static void names_destroy(struct source *s)
{
	struct src_names *n = container_of(s, struct src_names, base);

	if (n->x.bad > 5)
		pr_warn("%s: %llu invalid names in total", n->lr.path,
			(unsigned long long)n->x.bad);
	expand_report(&n->x, n->lr.path);
	lr_close(&n->lr);
	free(n);
}

/**
 * src_names() - one unit per valid line of @path.
 * @path:  file or "-"
 * @types: types to ask for each name (unless the line names one)
 * @nt:    number of types
 * @skip:  units already done
 *
 * A second column that parses as an RR type overrides @types for that
 * line; this is the format of the lost file, so it can be fed back as is.
 */
struct source *src_names(const char *path, const uint16_t *types, int nt,
			 uint64_t skip)
{
	struct src_names *n = xcalloc(1, sizeof(*n));

	if (lr_open(&n->lr, path)) {
		free(n);
		return NULL;
	}
	n->lr.interruptible = true;
	expand_init(&n->x, types, nt, skip);
	n->base.next = names_next;
	n->base.destroy = names_destroy;
	return &n->base;
}

/* ---------------------------------------------------------------------- */
/* Brute force: word x domain                                             */
/* ---------------------------------------------------------------------- */

struct src_brute {
	struct source base;
	struct lreader lr;
	struct expand x;
	char **domains;
	int nd, di;
	char word[LR_MAX_LINE + 1];
	size_t wl;
	bool have_word;
};

static int brute_next(struct source *s, struct task *t)
{
	struct src_brute *b = container_of(s, struct src_brute, base);

	while (!b->x.have) {
		char name[600];
		size_t dl;

		if (!b->have_word || b->di == b->nd) {
			const char *line, *tok;
			size_t len, tl;
			int r = lr_next(&b->lr, &line, &len);

			if (r <= 0)
				return r;
			tok = tok_first(line, len, &tl);
			if (!tl || *tok == '#' || tl > 253) {
				b->have_word = false;
				continue;
			}
			memcpy(b->word, tok, tl);
			b->wl = tl;
			b->di = 0;
			b->have_word = true;
		}
		dl = strlen(b->domains[b->di]);
		if (b->wl + 1 + dl >= sizeof(name)) {
			b->di++;
			continue;
		}
		memcpy(name, b->word, b->wl);
		name[b->wl] = '.';
		memcpy(name + b->wl + 1, b->domains[b->di], dl);
		b->x.tag = (uint32_t)b->di;
		b->di++;
		b->x.wlen = name_to_wire(name, b->wl + 1 + dl, b->x.wire);
		if (b->x.wlen < 0) {
			b->x.bad++;
			continue;
		}
		if (expand_special(&b->x))
			continue;
		expand_take(&b->x, NULL, 0);
	}
	expand_emit(&b->x, t);
	return 1;
}

static void brute_destroy(struct source *s)
{
	struct src_brute *b = container_of(s, struct src_brute, base);

	if (b->x.bad)
		pr_warn("brute: %llu word.domain combinations were not valid names",
			(unsigned long long)b->x.bad);
	expand_report(&b->x, "brute");
	lr_close(&b->lr);
	free(b);
}

/**
 * src_brute() - every word of @wordlist under every domain.
 * @wordlist: file of labels (may contain dots for deeper names)
 * @domains:  zones (text, no trailing dot required)
 * @nd:       number of zones
 * @types:    RR types per name
 * @nt:       number of types
 * @skip:     units already done
 *
 * Order is word-major (w1.d1, w1.d2, ..., w2.d1, ...), which spreads the
 * load over all zones. task.tag is the domain index, for the wildcard
 * filter.
 */
struct source *src_brute(const char *wordlist, char **domains, int nd,
			 const uint16_t *types, int nt, uint64_t skip)
{
	struct src_brute *b = xcalloc(1, sizeof(*b));

	if (lr_open(&b->lr, wordlist)) {
		free(b);
		return NULL;
	}
	b->lr.interruptible = true;
	expand_init(&b->x, types, nt, skip);
	b->domains = domains;
	b->nd = nd;
	b->base.next = brute_next;
	b->base.destroy = brute_destroy;
	return &b->base;
}

/* ---------------------------------------------------------------------- */
/* Pattern: prefix %[0][width]{x,X,d} suffix over [start, end)            */
/* ---------------------------------------------------------------------- */

struct pattern {
	char pre[256], suf[256];
	size_t pl, sl;
	int width;
	bool zero, upper;
	char conv;
};

static int pattern_parse(const char *fmt, struct pattern *p, char *err,
			 size_t errlen)
{
	const char *f = fmt;
	char *o;
	bool seen = false;

	memset(p, 0, sizeof(*p));
	o = p->pre;
	while (*f) {
		size_t *ol = seen ? &p->sl : &p->pl;

		if (*f == '%' && f[1] == '%') {
			if (*ol >= 255)
				goto toolong;
			o[(*ol)++] = '%';
			f += 2;
			continue;
		}
		if (*f == '%') {
			if (seen) {
				snprintf(err, errlen, "only one %% placeholder allowed");
				return -1;
			}
			f++;
			if (*f == '0') {
				p->zero = true;
				f++;
			}
			/* stop accumulating past 20: "%2147483648x" used to
			 * overflow int into a negative width, pass the check
			 * below and become a huge size_t pad (crash) */
			for (; *f >= '0' && *f <= '9'; f++)
				if (p->width <= 20)
					p->width = p->width * 10 + (*f - '0');
			if (p->width > 20) {
				snprintf(err, errlen, "width above 20");
				return -1;
			}
			if (*f != 'x' && *f != 'X' && *f != 'd') {
				snprintf(err, errlen, "placeholder must be %%x, %%X or %%d");
				return -1;
			}
			p->conv = *f == 'd' ? 'd' : 'x';
			p->upper = *f == 'X';
			f++;
			seen = true;
			o = p->suf;
			continue;
		}
		if (*ol >= 255)
			goto toolong;
		o[(*ol)++] = *f++;
	}
	if (!seen) {
		snprintf(err, errlen, "no %%x / %%X / %%d placeholder");
		return -1;
	}
	return 0;
toolong:
	snprintf(err, errlen, "pattern too long");
	return -1;
}

/** pattern_check() - validate a pattern for the command line parser. */
int pattern_check(const char *fmt, char *err, size_t errlen)
{
	struct pattern p;

	return pattern_parse(fmt, &p, err, errlen);
}

/* Format @v into @out, return length. Hex uses the SIMD hex8 kernel. */
static size_t pattern_num(const struct pattern *p, uint64_t v, char *out)
{
	char tmp[24];
	size_t n = 0, pad;

	if (p->conv == 'x') {
		uint64_t hi = arch->hex8((uint32_t)(v >> 32), p->upper);
		uint64_t lo = arch->hex8((uint32_t)v, p->upper);
		size_t skip = 0;

		memcpy(tmp, &hi, 8);
		memcpy(tmp + 8, &lo, 8);
		while (skip < 15 && tmp[skip] == '0')
			skip++;
		n = 16 - skip;
		memmove(tmp, tmp + skip, n);
	} else {
		char r[24];
		size_t k = 0;

		do {
			r[k++] = (char)('0' + v % 10);
			v /= 10;
		} while (v);
		while (k)
			tmp[n++] = r[--k];
	}
	pad = (size_t)p->width > n ? (size_t)p->width - n : 0;
	memset(out, '0', pad);	/* %5x pads with zeros too: spaces are not valid in names */
	memcpy(out + pad, tmp, n);
	return pad + n;
}

struct src_pattern {
	struct source base;
	struct pattern p;
	struct expand x;
	uint64_t v, end;
};

static int pattern_next(struct source *s, struct task *t)
{
	struct src_pattern *ps = container_of(s, struct src_pattern, base);

	while (!ps->x.have) {
		char name[600];
		size_t n = 0;

		if (ps->v >= ps->end)
			return 0;
		memcpy(name, ps->p.pre, ps->p.pl);
		n = ps->p.pl;
		n += pattern_num(&ps->p, ps->v, name + n);
		memcpy(name + n, ps->p.suf, ps->p.sl);
		n += ps->p.sl;
		ps->v++;
		ps->x.wlen = name_to_wire(name, n, ps->x.wire);
		if (ps->x.wlen < 0) {
			if (ps->x.bad++ < 3)
				pr_warn("pattern: '%.*s' is not a valid name",
					(int)MIN(n, 80), name);
			continue;
		}
		if (expand_special(&ps->x))
			continue;
		expand_take(&ps->x, NULL, 0);
	}
	expand_emit(&ps->x, t);
	return 1;
}

static void pattern_destroy(struct source *s)
{
	struct src_pattern *ps = container_of(s, struct src_pattern, base);

	expand_report(&ps->x, "pattern");
	free(ps);
}

/**
 * src_pattern() - names from a printf-like pattern over [start, end).
 * @fmt:   e.g. "cloud-scanner-%08x.example.net"
 * @start: first value
 * @end:   one past the last value
 * @types: RR types
 * @nt:    number of types
 * @skip:  units already done
 *
 * Values are visited in order (no shuffle: names are independent, and
 * resolvers cache nothing useful between them anyway).
 */
struct source *src_pattern(const char *fmt, uint64_t start, uint64_t end,
			   const uint16_t *types, int nt, uint64_t skip)
{
	struct src_pattern *ps = xcalloc(1, sizeof(*ps));
	char err[128];

	if (pattern_parse(fmt, &ps->p, err, sizeof(err))) {
		pr_err("pattern: %s", err);
		free(ps);
		return NULL;
	}
	expand_init(&ps->x, types, nt, 0);
	ps->v = start + MIN(skip, end > start ? end - start : 0);
	ps->x.unit = ps->v - start;
	ps->end = end;
	ps->base.total = end > start ? end - start : 0;
	ps->base.next = pattern_next;
	ps->base.destroy = pattern_destroy;
	return &ps->base;
}

/* ---------------------------------------------------------------------- */
/* PTR sweep                                                              */
/* ---------------------------------------------------------------------- */

struct src_ptr {
	struct source base;
	const struct cidr_set *set;
	struct perm perm;
	srvset_fn fn;
	void *ctx;
	uint64_t i;
};

static int ptr_next(struct source *s, struct task *t)
{
	struct src_ptr *p = container_of(s, struct src_ptr, base);
	uint32_t ip, v;

	if (p->i >= p->set->total)
		return 0;
	ip = cidr_at(p->set, perm_at(&p->perm, p->i));
	memset(t, 0, offsetof(struct task, qname));
	t->unit = p->i++;
	t->ip = ip;
	t->qtype = DNS_T_PTR;
	t->nsub = 1;
	t->qlen = (uint8_t)ip4_ptr_wire(ip, t->qname);
	v = p->fn ? p->fn(p->ctx, ip) : 0;
	t->srvset = v & SRVSET_ID_MASK;
	if (v & SRVSET_F_NXCUT)
		t->flags |= TASK_F_NXCUT;
	if (v & SRVSET_F_AUDIT)
		t->flags |= TASK_F_NXAUDIT;
	if (v & SRVSET_F_LAMECUT)
		t->flags |= TASK_F_LAMECUT;
	if (v & SRVSET_F_LAMEAUDIT)
		t->flags |= TASK_F_LAMEAUDIT;
	return 1;
}

static void ptr_destroy(struct source *s)
{
	free(container_of(s, struct src_ptr, base));
}

/**
 * src_ptr() - one PTR question per address of @set.
 * @set:     indexed, normalized set (must outlive the source)
 * @seed:    permutation key
 * @shuffle: visit addresses in permuted order (spreads load over /24s)
 * @fn:      maps an address to a server set (authoritative mode), or NULL
 * @ctx:     for @fn
 * @skip:    units already done
 */
struct source *src_ptr(const struct cidr_set *set, uint64_t seed,
		       bool shuffle, srvset_fn fn, void *ctx, uint64_t skip)
{
	struct src_ptr *p = xcalloc(1, sizeof(*p));

	p->set = set;
	perm_init(&p->perm, set->total, seed, shuffle);
	p->fn = fn;
	p->ctx = ctx;
	p->i = MIN(skip, set->total);
	p->base.total = set->total;
	p->base.next = ptr_next;
	p->base.destroy = ptr_destroy;
	return &p->base;
}

/* ---------------------------------------------------------------------- */
/* In-memory list (internal phases)                                       */
/* ---------------------------------------------------------------------- */

struct src_list {
	struct source base;
	struct task *t;
	size_t n, i;
};

static int list_next(struct source *s, struct task *t)
{
	struct src_list *l = container_of(s, struct src_list, base);

	if (l->i >= l->n)
		return 0;
	*t = l->t[l->i++];
	return 1;
}

static void list_destroy(struct source *s)
{
	free(container_of(s, struct src_list, base));
}

/**
 * src_list() - tasks from an array (not copied; must outlive the source).
 * @tasks: array
 * @n:     count
 */
struct source *src_list(struct task *tasks, size_t n)
{
	struct src_list *l = xcalloc(1, sizeof(*l));

	l->t = tasks;
	l->n = n;
	l->base.total = n;
	l->base.next = list_next;
	l->base.destroy = list_destroy;
	return &l->base;
}
