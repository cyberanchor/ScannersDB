// SPDX-License-Identifier: MIT
/*
 * arch.c - CPU feature detection and the SIMD/inline-asm kernels.
 *
 * Every kernel exists as portable C (the reference) and, on x86-64, as
 * hand written SSE2, AVX2 and AVX-512BW sequences. tests/unit.c compares all
 * tiers against the reference on random inputs, so a tier is only trusted
 * when it is bit-for-bit identical to the scalar code.
 */
#include "arch.h"

#include <strings.h>

const struct arch_ops *arch;
struct cpu_features g_cpu;

/* 64-byte splat constants shared by all tiers (aligned for SSE2 m128). */
#define SPLAT64(b) { [0 ... 63] = (b) }
static const uint8_t K_DOT[64] __attribute__((aligned(64))) = SPLAT64('.');
static const uint8_t K_20[64]  __attribute__((aligned(64))) = SPLAT64(0x20);
static const uint8_t K_41[64]  __attribute__((aligned(64))) = SPLAT64(0x41);
static const uint8_t K_19[64]  __attribute__((aligned(64))) = SPLAT64(0x19);
static const uint8_t K_0F[16]  __attribute__((aligned(16))) = { [0 ... 15] = 0x0f };
static const uint8_t K_09[16]  __attribute__((aligned(16))) = { [0 ... 15] = 0x09 };
static const uint8_t K_30[16]  __attribute__((aligned(16))) = { [0 ... 15] = 0x30 };
static const uint8_t K_27[16]  __attribute__((aligned(16))) = { [0 ... 15] = 0x27 };
static const uint8_t K_07[16]  __attribute__((aligned(16))) = { [0 ... 15] = 0x07 };

/* ---------------------------------------------------------------------- */
/* CPUID / XGETBV                                                         */
/* ---------------------------------------------------------------------- */

#if defined(__x86_64__)
static void cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
	__asm__ __volatile__("cpuid"
			     : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
			     : "a"(leaf), "c"(sub));
}

static uint64_t xgetbv0(void)
{
	uint32_t lo, hi;

	__asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
	return ((uint64_t)hi << 32) | lo;
}
#endif

/**
 * cpu_detect() - fill @f from CPUID leaves 0, 1, 7 and the brand string.
 * @f: output
 *
 * XCR0 bit 1|2 (SSE+AVX state) gates AVX2; bits 5|6|7 (opmask, ZMM_Hi256,
 * Hi16_ZMM) additionally gate AVX-512. A hypervisor that hides XSAVE state
 * therefore downgrades the tier instead of crashing with #UD.
 */
void cpu_detect(struct cpu_features *f)
{
	memset(f, 0, sizeof(*f));
#if defined(__x86_64__)
	uint32_t r[4], max, ext;
	uint64_t xcr0 = 0;

	cpuid(0, 0, r);
	max = r[0];
	memcpy(f->vendor + 0, &r[1], 4);
	memcpy(f->vendor + 4, &r[3], 4);
	memcpy(f->vendor + 8, &r[2], 4);
	f->sse2 = true;			/* architectural on x86-64 */

	cpuid(1, 0, r);
	f->sse42 = r[2] & (1u << 20);
	f->popcnt = r[2] & (1u << 23);
	if ((r[2] & (1u << 27)) && (r[2] & (1u << 28))) {	/* OSXSAVE+AVX */
		xcr0 = xgetbv0();
		f->os_avx = (xcr0 & 0x6) == 0x6;
		f->os_avx512 = f->os_avx && (xcr0 & 0xe0) == 0xe0;
	}
	if (max >= 7) {
		cpuid(7, 0, r);
		f->bmi1 = r[1] & (1u << 3);
		f->avx2 = r[1] & (1u << 5);
		f->bmi2 = r[1] & (1u << 8);
		f->avx512f = r[1] & (1u << 16);
		f->avx512bw = r[1] & (1u << 30);
	}
	cpuid(0x80000000u, 0, r);
	ext = r[0];
	if (ext >= 0x80000004u) {
		for (uint32_t i = 0; i < 3; i++) {
			cpuid(0x80000002u + i, 0, r);
			memcpy(f->brand + 16 * i, r, 16);
		}
		/* trim the blanks some vendors pad with */
		size_t s = strspn(f->brand, " "), e;

		memmove(f->brand, f->brand + s, strlen(f->brand + s) + 1);
		e = strlen(f->brand);
		while (e && f->brand[e - 1] == ' ')
			f->brand[--e] = 0;
	}
#else
	strcpy(f->vendor, "unknown");
#endif
}

/* ---------------------------------------------------------------------- */
/* Helpers shared by all tiers                                            */
/* ---------------------------------------------------------------------- */

/* Clear every bit at position >= n in a 256-bit map. */
static inline void mask_tail(uint64_t w[4], size_t n)
{
	size_t i = n >> 6;

	if (i >= 4)
		return;
	w[i] &= (n & 63) ? (~0ULL >> (64 - (n & 63))) : 0;
	while (++i < 4)
		w[i] = 0;
}

static inline uint8_t ascii_lower(uint8_t c)
{
	return (uint8_t)(c - 'A') < 26 ? (uint8_t)(c | 0x20) : c;
}

/* ---------------------------------------------------------------------- */
/* SCALAR tier (reference)                                                */
/* ---------------------------------------------------------------------- */

static void scan_scalar(const uint8_t *p, size_t n, uint64_t d[4], uint64_t b[4])
{
	memset(d, 0, 4 * sizeof(*d));
	memset(b, 0, 4 * sizeof(*b));
	for (size_t i = 0; i < n && i < 256; i++) {
		uint8_t c = p[i];

		if (c == '.')
			d[i >> 6] |= 1ULL << (i & 63);
		if (c <= 0x20 || c >= 0x80)
			b[i >> 6] |= 1ULL << (i & 63);
	}
}

static bool eq_ci_scalar(const uint8_t *a, const uint8_t *b, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (ascii_lower(a[i]) != ascii_lower(b[i]))
			return false;
	return true;
}

static uint64_t hex8_scalar(uint32_t v, bool upper)
{
	const char *dig = upper ? "0123456789ABCDEF" : "0123456789abcdef";
	uint64_t r = 0;

	for (int i = 0; i < 8; i++)
		r |= (uint64_t)(uint8_t)dig[(v >> (28 - 4 * i)) & 0xf] << (8 * i);
	return r;
}

static uint32_t crc32c_table[8][256];

static void crc32c_init_table(void)
{
	for (uint32_t i = 0; i < 256; i++) {
		uint32_t c = i;

		for (int k = 0; k < 8; k++)
			c = (c >> 1) ^ (0x82f63b78u & (0u - (c & 1)));
		crc32c_table[0][i] = c;
	}
	for (uint32_t i = 0; i < 256; i++)
		for (int t = 1; t < 8; t++)
			crc32c_table[t][i] = (crc32c_table[t - 1][i] >> 8) ^
				crc32c_table[0][crc32c_table[t - 1][i] & 0xff];
}

/* Slicing-by-8 software CRC-32C. */
static uint32_t crc32c_sw(uint32_t crc, const void *buf, size_t n)
{
	const uint8_t *p = buf;

	crc = ~crc;
	while (n >= 8) {
		uint64_t v;

		memcpy(&v, p, 8);
		v ^= crc;
		crc = crc32c_table[7][v & 0xff] ^
		      crc32c_table[6][(v >> 8) & 0xff] ^
		      crc32c_table[5][(v >> 16) & 0xff] ^
		      crc32c_table[4][(v >> 24) & 0xff] ^
		      crc32c_table[3][(v >> 32) & 0xff] ^
		      crc32c_table[2][(v >> 40) & 0xff] ^
		      crc32c_table[1][(v >> 48) & 0xff] ^
		      crc32c_table[0][v >> 56];
		p += 8;
		n -= 8;
	}
	while (n--)
		crc = (crc >> 8) ^ crc32c_table[0][(crc ^ *p++) & 0xff];
	return ~crc;
}

#if defined(__x86_64__)
/* ---------------------------------------------------------------------- */
/* CRC32 instruction (SSE4.2)                                             */
/* ---------------------------------------------------------------------- */

static uint32_t crc32c_hw(uint32_t crc, const void *buf, size_t n)
{
	const uint8_t *p = buf;
	uint64_t c = (uint32_t)~crc;
	uint32_t c32;

	while (n >= 8) {
		uint64_t v;

		memcpy(&v, p, 8);
		__asm__("crc32q %1, %0" : "+r"(c) : "rm"(v));
		p += 8;
		n -= 8;
	}
	c32 = (uint32_t)c;
	while (n--) {
		__asm__("crc32b %1, %0" : "+r"(c32) : "rm"(*p));
		p++;
	}
	return ~c32;
}

/* ---------------------------------------------------------------------- */
/* SSE2 tier                                                              */
/* ---------------------------------------------------------------------- */

/*
 * 16 bytes per iteration: PCMPEQB against '.', PCMPGTB against 0x20 (signed,
 * so 0x80..0xff also fail the "greater than space" test), two PMOVMSKB.
 */
static void scan_sse2(const uint8_t *p, size_t n, uint64_t d[4], uint64_t b[4])
{
	size_t chunks = (n + 15) >> 4;
	uint16_t *dm = (uint16_t *)d, *bm = (uint16_t *)b;
	const uint8_t *src = p;

	d[0] = d[1] = d[2] = d[3] = 0;
	b[0] = b[1] = b[2] = b[3] = 0;
	if (!chunks)
		return;
	if (chunks > 16)
		chunks = 16;
	__asm__ __volatile__(
		"movdqa   %[dot], %%xmm7\n\t"
		"movdqa   %[spc], %%xmm6\n\t"
		"1:\n\t"
		"movdqu   (%[p]), %%xmm0\n\t"
		"movdqa   %%xmm0, %%xmm1\n\t"
		"pcmpeqb  %%xmm7, %%xmm0\n\t"
		"pcmpgtb  %%xmm6, %%xmm1\n\t"
		"pmovmskb %%xmm0, %%eax\n\t"
		"pmovmskb %%xmm1, %%edx\n\t"
		"notl     %%edx\n\t"
		"movw     %%ax, (%[dm])\n\t"
		"movw     %%dx, (%[bm])\n\t"
		"addq     $16, %[p]\n\t"
		"addq     $2, %[dm]\n\t"
		"addq     $2, %[bm]\n\t"
		"decq     %[n]\n\t"
		"jnz      1b\n\t"
		: [p] "+r"(src), [dm] "+r"(dm), [bm] "+r"(bm), [n] "+r"(chunks),
		  "+m"(*(uint64_t (*)[4])d), "+m"(*(uint64_t (*)[4])b)
		: [dot] "m"(*(const uint8_t (*)[16])K_DOT),
		  [spc] "m"(*(const uint8_t (*)[16])K_20),
		  "m"(*(const uint8_t (*)[256])p)
		: "rax", "rdx", "xmm0", "xmm1", "xmm6", "xmm7", "cc");
	mask_tail(d, n);
	mask_tail(b, n);
}

/*
 * Case folding without a table: t = x - 'A'; t <= 25 (unsigned, via PMINUB)
 * marks upper case letters; OR 0x20 into those lanes; PCMPEQB the folded
 * vectors. Label length bytes (0..63) are never in 'A'..'Z', so wire names
 * compare correctly too.
 */
static bool eq_ci_sse2(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint16_t m[16];
	size_t chunks = (n + 15) >> 4, cnt;
	const uint8_t *pa = a, *pb = b;
	uint16_t *pm = m;

	if (!n)
		return true;
	if (chunks > 16)
		return eq_ci_scalar(a, b, n);
	cnt = chunks;
	__asm__ __volatile__(
		"movdqa   %[k41], %%xmm5\n\t"
		"movdqa   %[k19], %%xmm6\n\t"
		"movdqa   %[k20], %%xmm7\n\t"
		"1:\n\t"
		"movdqu   (%[a]), %%xmm0\n\t"
		"movdqu   (%[b]), %%xmm1\n\t"
		"movdqa   %%xmm0, %%xmm2\n\t"
		"psubb    %%xmm5, %%xmm2\n\t"
		"movdqa   %%xmm2, %%xmm3\n\t"
		"pminub   %%xmm6, %%xmm3\n\t"
		"pcmpeqb  %%xmm2, %%xmm3\n\t"
		"pand     %%xmm7, %%xmm3\n\t"
		"por      %%xmm3, %%xmm0\n\t"
		"movdqa   %%xmm1, %%xmm2\n\t"
		"psubb    %%xmm5, %%xmm2\n\t"
		"movdqa   %%xmm2, %%xmm4\n\t"
		"pminub   %%xmm6, %%xmm4\n\t"
		"pcmpeqb  %%xmm2, %%xmm4\n\t"
		"pand     %%xmm7, %%xmm4\n\t"
		"por      %%xmm4, %%xmm1\n\t"
		"pcmpeqb  %%xmm1, %%xmm0\n\t"
		"pmovmskb %%xmm0, %%eax\n\t"
		"movw     %%ax, (%[m])\n\t"
		"addq     $16, %[a]\n\t"
		"addq     $16, %[b]\n\t"
		"addq     $2, %[m]\n\t"
		"decq     %[n]\n\t"
		"jnz      1b\n\t"
		: [a] "+r"(pa), [b] "+r"(pb), [m] "+r"(pm), [n] "+r"(cnt),
		  "=m"(m)
		: [k41] "m"(*(const uint8_t (*)[16])K_41),
		  [k19] "m"(*(const uint8_t (*)[16])K_19),
		  [k20] "m"(*(const uint8_t (*)[16])K_20),
		  "m"(*(const uint8_t (*)[256])a), "m"(*(const uint8_t (*)[256])b)
		: "rax", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6",
		  "xmm7", "cc");
	for (size_t i = 0; i < chunks; i++) {
		size_t rem = n - 16 * i;
		uint16_t want = rem >= 16 ? 0xffff : (uint16_t)((1u << rem) - 1);

		if ((m[i] & want) != want)
			return false;
	}
	return true;
}

/*
 * Nibble spread: BSWAP puts the most significant byte first, PSRLW $4 moves
 * every high nibble down, PUNPCKLBW interleaves high/low nibbles, PAND 0x0f
 * isolates them, then '0' + n + (n > 9 ? 39 or 7 : 0) via PCMPGTB/PAND/PADDB.
 */
static uint64_t hex8_sse2(uint32_t v, bool upper)
{
	uint64_t r;
	uint32_t be = bswap32(v);
	const uint8_t *adj = upper ? K_07 : K_27;

	__asm__(
		"movd      %k[v], %%xmm0\n\t"
		"movdqa    %%xmm0, %%xmm1\n\t"
		"psrlw     $4, %%xmm1\n\t"
		"punpcklbw %%xmm0, %%xmm1\n\t"
		"pand      %[k0f], %%xmm1\n\t"
		"movdqa    %%xmm1, %%xmm2\n\t"
		"pcmpgtb   %[k09], %%xmm2\n\t"
		"pand      %[adj], %%xmm2\n\t"
		"paddb     %[k30], %%xmm1\n\t"
		"paddb     %%xmm2, %%xmm1\n\t"
		"movq      %%xmm1, %[r]\n\t"
		: [r] "=r"(r)
		: [v] "r"(be), [k0f] "m"(*(const uint8_t (*)[16])K_0F),
		  [k09] "m"(*(const uint8_t (*)[16])K_09),
		  [adj] "m"(*(const uint8_t (*)[16])adj),
		  [k30] "m"(*(const uint8_t (*)[16])K_30)
		: "xmm0", "xmm1", "xmm2");
	return r;
}

/* ---------------------------------------------------------------------- */
/* AVX2 tier                                                              */
/* ---------------------------------------------------------------------- */

static void scan_avx2(const uint8_t *p, size_t n, uint64_t d[4], uint64_t b[4])
{
	size_t chunks = (n + 31) >> 5;
	uint32_t *dm = (uint32_t *)d, *bm = (uint32_t *)b;
	const uint8_t *src = p;

	d[0] = d[1] = d[2] = d[3] = 0;
	b[0] = b[1] = b[2] = b[3] = 0;
	if (!chunks)
		return;
	if (chunks > 8)
		chunks = 8;
	__asm__ __volatile__(
		"vmovdqu   %[dot], %%ymm7\n\t"
		"vmovdqu   %[spc], %%ymm6\n\t"
		"1:\n\t"
		"vmovdqu   (%[p]), %%ymm0\n\t"
		"vpcmpeqb  %%ymm7, %%ymm0, %%ymm1\n\t"
		"vpcmpgtb  %%ymm6, %%ymm0, %%ymm2\n\t"
		"vpmovmskb %%ymm1, %%eax\n\t"
		"vpmovmskb %%ymm2, %%edx\n\t"
		"notl      %%edx\n\t"
		"movl      %%eax, (%[dm])\n\t"
		"movl      %%edx, (%[bm])\n\t"
		"addq      $32, %[p]\n\t"
		"addq      $4, %[dm]\n\t"
		"addq      $4, %[bm]\n\t"
		"decq      %[n]\n\t"
		"jnz       1b\n\t"
		"vzeroupper\n\t"
		: [p] "+r"(src), [dm] "+r"(dm), [bm] "+r"(bm), [n] "+r"(chunks),
		  "+m"(*(uint64_t (*)[4])d), "+m"(*(uint64_t (*)[4])b)
		: [dot] "m"(*(const uint8_t (*)[32])K_DOT),
		  [spc] "m"(*(const uint8_t (*)[32])K_20),
		  "m"(*(const uint8_t (*)[256])p)
		: "rax", "rdx", "xmm0", "xmm1", "xmm2", "xmm6", "xmm7", "cc");
	mask_tail(d, n);
	mask_tail(b, n);
}

static bool eq_ci_avx2(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint32_t m[8];
	size_t chunks = (n + 31) >> 5, cnt;
	const uint8_t *pa = a, *pb = b;
	uint32_t *pm = m;

	if (!n)
		return true;
	if (chunks > 8)
		return eq_ci_scalar(a, b, n);
	cnt = chunks;
	__asm__ __volatile__(
		"vmovdqu   %[k41], %%ymm5\n\t"
		"vmovdqu   %[k19], %%ymm6\n\t"
		"vmovdqu   %[k20], %%ymm7\n\t"
		"1:\n\t"
		"vmovdqu   (%[a]), %%ymm0\n\t"
		"vmovdqu   (%[b]), %%ymm1\n\t"
		"vpsubb    %%ymm5, %%ymm0, %%ymm2\n\t"
		"vpminub   %%ymm6, %%ymm2, %%ymm3\n\t"
		"vpcmpeqb  %%ymm2, %%ymm3, %%ymm3\n\t"
		"vpand     %%ymm7, %%ymm3, %%ymm3\n\t"
		"vpor      %%ymm3, %%ymm0, %%ymm0\n\t"
		"vpsubb    %%ymm5, %%ymm1, %%ymm2\n\t"
		"vpminub   %%ymm6, %%ymm2, %%ymm4\n\t"
		"vpcmpeqb  %%ymm2, %%ymm4, %%ymm4\n\t"
		"vpand     %%ymm7, %%ymm4, %%ymm4\n\t"
		"vpor      %%ymm4, %%ymm1, %%ymm1\n\t"
		"vpcmpeqb  %%ymm1, %%ymm0, %%ymm0\n\t"
		"vpmovmskb %%ymm0, %%eax\n\t"
		"movl      %%eax, (%[m])\n\t"
		"addq      $32, %[a]\n\t"
		"addq      $32, %[b]\n\t"
		"addq      $4, %[m]\n\t"
		"decq      %[n]\n\t"
		"jnz       1b\n\t"
		"vzeroupper\n\t"
		: [a] "+r"(pa), [b] "+r"(pb), [m] "+r"(pm), [n] "+r"(cnt),
		  "=m"(m)
		: [k41] "m"(*(const uint8_t (*)[32])K_41),
		  [k19] "m"(*(const uint8_t (*)[32])K_19),
		  [k20] "m"(*(const uint8_t (*)[32])K_20),
		  "m"(*(const uint8_t (*)[256])a), "m"(*(const uint8_t (*)[256])b)
		: "rax", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6",
		  "xmm7", "cc");
	for (size_t i = 0; i < chunks; i++) {
		size_t rem = n - 32 * i;
		uint32_t want = rem >= 32 ? 0xffffffffu : (uint32_t)((1ULL << rem) - 1);

		if ((m[i] & want) != want)
			return false;
	}
	return true;
}

/* ---------------------------------------------------------------------- */
/* AVX-512BW tier: compares straight into opmask registers. Only zmm16+   */
/* are touched, which have no legacy-SSE alias, so no VZEROUPPER is due.  */
/* ---------------------------------------------------------------------- */

/* target() only lets GCC accept the zmm16+/k-register clobbers. */
#define AVX512_FN __attribute__((target("avx512f,avx512bw")))

AVX512_FN static void scan_avx512(const uint8_t *p, size_t n, uint64_t d[4], uint64_t b[4])
{
	size_t chunks = (n + 63) >> 6;
	uint64_t *dm = d, *bm = b;
	const uint8_t *src = p;

	d[0] = d[1] = d[2] = d[3] = 0;
	b[0] = b[1] = b[2] = b[3] = 0;
	if (!chunks)
		return;
	if (chunks > 4)
		chunks = 4;
	__asm__ __volatile__(
		"vmovdqu8  %[dot], %%zmm17\n\t"
		"vmovdqu8  %[spc], %%zmm18\n\t"
		"1:\n\t"
		"vmovdqu8  (%[p]), %%zmm16\n\t"
		"vpcmpeqb  %%zmm17, %%zmm16, %%k1\n\t"
		"vpcmpgtb  %%zmm18, %%zmm16, %%k2\n\t"
		"kmovq     %%k1, %%rax\n\t"
		"kmovq     %%k2, %%rdx\n\t"
		"notq      %%rdx\n\t"
		"movq      %%rax, (%[dm])\n\t"
		"movq      %%rdx, (%[bm])\n\t"
		"addq      $64, %[p]\n\t"
		"addq      $8, %[dm]\n\t"
		"addq      $8, %[bm]\n\t"
		"decq      %[n]\n\t"
		"jnz       1b\n\t"
		: [p] "+r"(src), [dm] "+r"(dm), [bm] "+r"(bm), [n] "+r"(chunks),
		  "+m"(*(uint64_t (*)[4])d), "+m"(*(uint64_t (*)[4])b)
		: [dot] "m"(*(const uint8_t (*)[64])K_DOT),
		  [spc] "m"(*(const uint8_t (*)[64])K_20),
		  "m"(*(const uint8_t (*)[256])p)
		: "rax", "rdx", "xmm16", "xmm17", "xmm18", "k1", "k2", "cc");
	mask_tail(d, n);
	mask_tail(b, n);
}

AVX512_FN static bool eq_ci_avx512(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint64_t m[4];
	size_t chunks = (n + 63) >> 6, cnt;
	const uint8_t *pa = a, *pb = b;
	uint64_t *pm = m;

	if (!n)
		return true;
	if (chunks > 4)
		return eq_ci_scalar(a, b, n);
	cnt = chunks;
	__asm__ __volatile__(
		"vmovdqu8  %[k41], %%zmm20\n\t"
		"vmovdqu8  %[k19], %%zmm21\n\t"
		"vmovdqu8  %[k20], %%zmm22\n\t"
		"1:\n\t"
		"vmovdqu8  (%[a]), %%zmm16\n\t"
		"vmovdqu8  (%[b]), %%zmm17\n\t"
		"vpsubb    %%zmm20, %%zmm16, %%zmm18\n\t"
		"vpcmpub   $2, %%zmm21, %%zmm18, %%k1\n\t"
		"vpaddb    %%zmm22, %%zmm16, %%zmm16%{%%k1%}\n\t"
		"vpsubb    %%zmm20, %%zmm17, %%zmm19\n\t"
		"vpcmpub   $2, %%zmm21, %%zmm19, %%k2\n\t"
		"vpaddb    %%zmm22, %%zmm17, %%zmm17%{%%k2%}\n\t"
		"vpcmpeqb  %%zmm17, %%zmm16, %%k3\n\t"
		"kmovq     %%k3, %%rax\n\t"
		"movq      %%rax, (%[m])\n\t"
		"addq      $64, %[a]\n\t"
		"addq      $64, %[b]\n\t"
		"addq      $8, %[m]\n\t"
		"decq      %[n]\n\t"
		"jnz       1b\n\t"
		: [a] "+r"(pa), [b] "+r"(pb), [m] "+r"(pm), [n] "+r"(cnt),
		  "=m"(m)
		: [k41] "m"(*(const uint8_t (*)[64])K_41),
		  [k19] "m"(*(const uint8_t (*)[64])K_19),
		  [k20] "m"(*(const uint8_t (*)[64])K_20),
		  "m"(*(const uint8_t (*)[256])a), "m"(*(const uint8_t (*)[256])b)
		: "rax", "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21",
		  "xmm22", "k1", "k2", "k3", "cc");
	for (size_t i = 0; i < chunks; i++) {
		size_t rem = n - 64 * i;
		uint64_t want = rem >= 64 ? ~0ULL : (1ULL << rem) - 1;

		if ((m[i] & want) != want)
			return false;
	}
	return true;
}
#endif /* __x86_64__ */

/* ---------------------------------------------------------------------- */
/* Dispatch                                                               */
/* ---------------------------------------------------------------------- */

static struct arch_ops tiers[SIMD_NLEVELS] = {
	[SIMD_SCALAR] = { "scalar", SIMD_SCALAR, scan_scalar, eq_ci_scalar,
			  hex8_scalar, crc32c_sw },
#if defined(__x86_64__)
	[SIMD_SSE2]   = { "sse2", SIMD_SSE2, scan_sse2, eq_ci_sse2,
			  hex8_sse2, crc32c_sw },
	[SIMD_AVX2]   = { "avx2", SIMD_AVX2, scan_avx2, eq_ci_avx2,
			  hex8_sse2, crc32c_sw },
	[SIMD_AVX512] = { "avx512", SIMD_AVX512, scan_avx512, eq_ci_avx512,
			  hex8_sse2, crc32c_sw },
#endif
};
static bool tier_ok[SIMD_NLEVELS];

const char *simd_level_name(enum simd_level level)
{
	static const char *const names[] = { "scalar", "sse2", "avx2", "avx512" };

	return level < SIMD_NLEVELS ? names[level] : "?";
}

/**
 * arch_tier() - a specific tier, for tests and the benchmark.
 * @level: tier
 *
 * Return: the tier, or NULL when this CPU/OS cannot run it.
 */
const struct arch_ops *arch_tier(enum simd_level level)
{
	if (level >= SIMD_NLEVELS || !tier_ok[level])
		return NULL;
	return &tiers[level];
}

/**
 * arch_init() - detect the CPU and select the dispatch tier.
 * @force: NULL or "auto" for the widest usable tier, else a tier name
 *
 * The SCALAR tier always keeps the software CRC so that tests can compare
 * the CRC32 instruction against it; every other tier uses the instruction
 * when SSE4.2 is present.
 *
 * Return: 0, or -1 if @force names an unknown or unsupported tier.
 */
int arch_init(const char *force)
{
	int best = SIMD_SCALAR;

	crc32c_init_table();
	cpu_detect(&g_cpu);
	tier_ok[SIMD_SCALAR] = true;
#if defined(__x86_64__)
	tier_ok[SIMD_SSE2] = true;
	tier_ok[SIMD_AVX2] = g_cpu.avx2 && g_cpu.os_avx;
	tier_ok[SIMD_AVX512] = g_cpu.avx512f && g_cpu.avx512bw && g_cpu.os_avx512;
	if (g_cpu.sse42)
		for (int i = SIMD_SSE2; i < SIMD_NLEVELS; i++)
			tiers[i].crc32c = crc32c_hw;
#endif
	/*
	 * "auto" stops at AVX2. In the full pipeline (bench pipeline) the
	 * AVX-512 tier is 10-15 % slower on Zen 4 although each kernel alone
	 * is faster: names are ~30 bytes, i.e. one 32-byte AVX2 step, while
	 * the 512-bit path loads three 64-byte constants per call and runs
	 * double-pumped. --simd avx512 still selects it.
	 */
	for (int i = 0; i <= SIMD_AVX2; i++)
		if (tier_ok[i])
			best = i;
	if (force && *force && strcmp(force, "auto") != 0) {
		for (int i = 0; i < SIMD_NLEVELS; i++) {
			if (strcasecmp(force, simd_level_name(i)) == 0) {
				if (!tier_ok[i])
					return -1;
				arch = &tiers[i];
				return 0;
			}
		}
		return -1;
	}
	arch = &tiers[best];
	return 0;
}

/**
 * name_to_wire_ops() - name_to_wire() through an explicit tier.
 * @ops: tier
 * @txt: name text
 * @len: length of @txt
 * @out: WIRE_BUF bytes
 *
 * The text is copied to @out + 1 and a '.' is put at @out[0]; then every
 * dot is replaced by the distance to the next one, which is exactly the
 * label length. The tier only has to find dots and bad bytes, the rest is
 * a TZCNT walk over the dot bitmap.
 *
 * Return: wire length or -1.
 */
int name_to_wire_ops(const struct arch_ops *ops, const char *txt, size_t len,
		     uint8_t *out)
{
	uint64_t dots[4], bad[4];
	size_t n, prev = 0;

	if (len && txt[len - 1] == '.')
		len--;
	if (len == 0) {
		out[0] = 0;
		return 1;
	}
	if (len > 253)
		return -1;
	out[0] = '.';
	memcpy(out + 1, txt, len);
	n = len + 1;
	ops->scan(out, n, dots, bad);
	if (bad[0] | bad[1] | bad[2] | bad[3])
		return -1;
	dots[0] &= ~1ULL;		/* the sentinel at out[0] */
	for (int w = 0; w < 4; w++) {
		uint64_t m = dots[w];

		while (m) {
			size_t q = (size_t)w * 64 + (size_t)__builtin_ctzll(m);
			size_t lab = q - prev - 1;

			if (lab == 0 || lab > 63)
				return -1;
			out[prev] = (uint8_t)lab;
			prev = q;
			m &= m - 1;
		}
	}
	if (n - prev - 1 == 0 || n - prev - 1 > 63)
		return -1;
	out[prev] = (uint8_t)(n - prev - 1);
	out[n] = 0;
	return (int)n + 1;
}
