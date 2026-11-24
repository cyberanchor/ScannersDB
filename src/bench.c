// SPDX-License-Identifier: MIT
/*
 * bench.c - "cpu" and "bench": show the dispatch decision and measure every
 *           kernel on every tier this machine can run.
 */
#include "app.h"

static volatile uint64_t sink_u64;

/* Cycles and ns per call of @fn over @iters iterations. */
#define MEASURE(label, tier, iters, body)				\
	do {								\
		uint64_t c0 = rdtsc_begin(), t0 = now_ns();		\
		for (size_t it = 0; it < (iters); it++) {		\
			body;						\
		}							\
		uint64_t c1 = rdtsc_end(), t1 = now_ns();		\
		printf("  %-14s %-7s %8.2f ns  %8.1f cycles\n", label,	\
		       (tier)->name, (double)(t1 - t0) / (double)(iters),	\
		       (double)(c1 - c0) / (double)(iters));		\
	} while (0)

int cmd_cpu(struct opts *o)
{
	printf("cpu:      %s (%s)\n", g_cpu.brand[0] ? g_cpu.brand : "?", g_cpu.vendor);
	printf("features: sse2=%d sse4.2=%d popcnt=%d bmi1=%d bmi2=%d avx2=%d "
	       "avx512f=%d avx512bw=%d os_avx=%d os_avx512=%d\n",
	       g_cpu.sse2, g_cpu.sse42, g_cpu.popcnt, g_cpu.bmi1, g_cpu.bmi2,
	       g_cpu.avx2, g_cpu.avx512f, g_cpu.avx512bw, g_cpu.os_avx,
	       g_cpu.os_avx512);
	printf("tiers:   ");
	for (int i = 0; i < SIMD_NLEVELS; i++)
		if (arch_tier(i))
			printf(" %s", simd_level_name(i));
	printf("\nselected: %s (crc32c: %s)\n", arch->name,
	       g_cpu.sse42 && arch->level != SIMD_SCALAR ? "crc32 instruction"
							 : "software");
	return 0;
}

int cmd_bench(struct opts *o)
{
	enum { NNAMES = 4096 };
	static char names[NNAMES][128];
	static size_t lens[NNAMES];
	static uint8_t wa[NNAMES][WIRE_BUF], wb[NNAMES][WIRE_BUF];
	static const char *const words[] = {
		"www", "mail", "cloud-scanner", "api", "cdn", "eu-west-1",
		"compute", "internet-research-project", "net", "com", "org",
		"linodeusercontent", "in-addr", "arpa", "ns1", "static",
	};
	struct rng r;
	size_t iters = 4u << 20;
	uint8_t tmp[WIRE_BUF];

	rng_seed(&r, 42);
	for (int i = 0; i < NNAMES; i++) {
		size_t n = 0;
		int labels = 2 + (int)(rng_next(&r) % 5);

		for (int l = 0; l < labels; l++) {
			const char *w = words[rng_next(&r) % ARRAY_SIZE(words)];

			n += (size_t)snprintf(names[i] + n, sizeof(names[i]) - n, "%s%s",
					      l ? "." : "", w);
		}
		lens[i] = n;
		name_to_wire_ops(arch_tier(SIMD_SCALAR), names[i], n, wa[i]);
		memcpy(wb[i], wa[i], WIRE_BUF);
		for (size_t k = 0; k < n; k++)
			if (rng_next(&r) & 1 && wb[i][k] >= 'a' && wb[i][k] <= 'z')
				wb[i][k] ^= 0x20;
	}
	cmd_cpu(o);
	printf("\n%zu iterations per row, names of 7..80 characters\n", iters);
	for (int lv = 0; lv < SIMD_NLEVELS; lv++) {
		const struct arch_ops *t = arch_tier(lv);

		if (!t)
			continue;
		printf("%s\n", t->name);
		MEASURE("name_to_wire", t, iters, {
			size_t k = it & (NNAMES - 1);
			sink_u64 += (uint64_t)name_to_wire_ops(t, names[k], lens[k], tmp);
		});
		MEASURE("eq_ci", t, iters, {
			size_t k = it & (NNAMES - 1);
			sink_u64 += t->eq_ci(wa[k], wb[k], lens[k] + 2);
		});
		MEASURE("hex8", t, iters, sink_u64 += t->hex8((uint32_t)it, false));
		MEASURE("crc32c(64B)", t, iters, {
			size_t k = it & (NNAMES - 1);
			sink_u64 += t->crc32c(0, wa[k], 64);
		});
	}
	return 0;
}
