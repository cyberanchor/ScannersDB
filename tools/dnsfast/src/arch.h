/* SPDX-License-Identifier: MIT */
/*
 * arch.h - CPU feature detection and the hot-path kernels written in inline
 *          assembly, selected once at startup through a dispatch table.
 *
 * The per-packet work of a DNS sweeper is small and repetitive: turn a text
 * name into wire format, compare the question of a reply with the one that
 * was sent, hash short strings and print counters as hex. Each of these has
 * a scalar reference implementation and up to three SIMD tiers:
 *
 *   SCALAR   portable C, the reference for differential tests
 *   SSE2     16 bytes per step (always present on x86-64)
 *   AVX2     32 bytes per step, ends with VZEROUPPER
 *   AVX512   64 bytes per step (AVX-512BW, opmask registers, zmm16-zmm22
 *            only, so no AVX/SSE transition state is left dirty)
 *
 * The SIMD tiers are inline asm on purpose: the instruction sequence is the
 * point of the exercise, and inline asm needs no -mavx2/-mavx512bw flags, so
 * the same binary runs on any x86-64 and picks the widest tier the CPU and
 * the OS (XCR0) actually enable. On a non-x86 build only SCALAR exists.
 *
 * Buffer contract: every kernel may read up to ARCH_OVERREAD bytes past the
 * logical end of its input. Callers keep their name buffers WIRE_BUF bytes
 * long, which always covers that.
 */
#ifndef DNSFAST_ARCH_H
#define DNSFAST_ARCH_H

#include "compat.h"

/** Maximum bytes a SIMD kernel reads beyond the logical end of its input. */
#define ARCH_OVERREAD	64
/** Size of every buffer that holds a wire-format name (255 + slack). */
#define WIRE_BUF	320

enum simd_level {
	SIMD_SCALAR = 0,
	SIMD_SSE2,
	SIMD_AVX2,
	SIMD_AVX512,
	SIMD_NLEVELS
};

/**
 * struct cpu_features - what CPUID and XGETBV report.
 *
 * AVX tiers are only "usable" when the OS saves the corresponding register
 * state (OSXSAVE set and the right XCR0 bits), not merely when CPUID lists
 * the instruction set.
 */
struct cpu_features {
	char vendor[13];
	char brand[49];
	bool sse2, sse42, popcnt, bmi1, bmi2;
	bool avx2, avx512f, avx512bw;
	bool os_avx, os_avx512;
};

/**
 * struct arch_ops - one dispatch tier.
 * @name:   tier name for logs and --simd
 * @level:  enum simd_level
 * @scan:   mark '.' bytes and invalid bytes (<= 0x20 or >= 0x80) of
 *          @p[0..n) in two 256-bit bitmaps; bits at and after @n are zero
 * @eq_ci:  ASCII case-insensitive equality of two n-byte buffers
 * @hex8:   eight hex digits of @v, most significant first, packed in a
 *          little-endian uint64_t (byte 0 is the first character)
 * @crc32c: CRC-32C (Castagnoli) update, SSE4.2 CRC32 instruction if present
 */
struct arch_ops {
	const char *name;
	enum simd_level level;
	void (*scan)(const uint8_t *p, size_t n, uint64_t dots[4],
		     uint64_t bad[4]);
	bool (*eq_ci)(const uint8_t *a, const uint8_t *b, size_t n);
	uint64_t (*hex8)(uint32_t v, bool upper);
	uint32_t (*crc32c)(uint32_t crc, const void *p, size_t n);
};

/** The tier selected by arch_init(); never NULL after arch_init(). */
extern const struct arch_ops *arch;
extern struct cpu_features g_cpu;

void cpu_detect(struct cpu_features *f);
int arch_init(const char *force);
const struct arch_ops *arch_tier(enum simd_level level);
const char *simd_level_name(enum simd_level level);

int name_to_wire_ops(const struct arch_ops *ops, const char *txt, size_t len,
		     uint8_t *out);

/**
 * name_to_wire() - presentation name to uncompressed wire format.
 * @txt: name, not necessarily NUL terminated; a trailing dot is optional
 * @len: length of @txt
 * @out: WIRE_BUF bytes
 *
 * Labels must be 1..63 bytes, the whole name at most 253 characters, and
 * no byte may be a control character, a space or non-ASCII. Escapes
 * (\DDD, \.) are not interpreted: a backslash is an ordinary byte and is
 * sent literally (it passes the byte check).
 *
 * Return: wire length (1..255) or -1 if the name is invalid.
 */
static inline int name_to_wire(const char *txt, size_t len, uint8_t *out)
{
	return name_to_wire_ops(arch, txt, len, out);
}

/* ---------------------------------------------------------------------- */
/* Single instructions that the rest of the program uses directly.        */
/* ---------------------------------------------------------------------- */

/** cpu_relax() - spin-wait hint (PAUSE), also a compiler barrier. */
static inline void cpu_relax(void)
{
#if defined(__x86_64__)
	__asm__ __volatile__("pause" ::: "memory");
#else
	__asm__ __volatile__("" ::: "memory");
#endif
}

/** prefetch() - pull the cache line at @p into all cache levels. */
static inline void prefetch(const void *p)
{
#if defined(__x86_64__)
	__asm__ __volatile__("prefetcht0 %0" :: "m"(*(const char *)p));
#else
	__builtin_prefetch(p);
#endif
}

/** prefetchw() - prefetch for write, avoids a later RFO miss (PREFETCHW). */
static inline void prefetchw(const void *p)
{
	__builtin_prefetch(p, 1, 3);
}

/** bswap32() - byte swap (BSWAP), host order <-> network order on x86. */
static inline uint32_t bswap32(uint32_t x)
{
#if defined(__x86_64__)
	__asm__("bswap %0" : "+r"(x));
	return x;
#else
	return __builtin_bswap32(x);
#endif
}

/** rdtsc_begin() - serialised timestamp counter read, for benchmarks only. */
static inline uint64_t rdtsc_begin(void)
{
#if defined(__x86_64__)
	uint32_t lo, hi;

	__asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
	return ((uint64_t)hi << 32) | lo;
#else
	return now_ns();
#endif
}

/** rdtsc_end() - RDTSCP + LFENCE so later work cannot start early. */
static inline uint64_t rdtsc_end(void)
{
#if defined(__x86_64__)
	uint32_t lo, hi, aux;

	__asm__ __volatile__("rdtscp\n\tlfence"
			     : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
	(void)aux;
	return ((uint64_t)hi << 32) | lo;
#else
	return now_ns();
#endif
}

/** crc32c() - CRC-32C of @n bytes through the selected tier. */
static inline uint32_t crc32c(const void *p, size_t n)
{
	return arch->crc32c(0, p, n);
}

#endif /* DNSFAST_ARCH_H */
