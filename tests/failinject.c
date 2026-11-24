/*
 * failinject.c - LD_PRELOAD shim for sendmmsg(2) failure paths.
 *
 *   FAIL_EVERY=N    every N-th call fails with FAIL_ERRNO (default EAGAIN)
 *   FAIL_ERRNO=E    errno number to inject (11 EAGAIN, 105 ENOBUFS, 1 EPERM)
 *   FAIL_PARTIAL=N  every N-th call sends only half of the batch
 *
 * Prints how many failures it injected when the process exits.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>

static _Atomic unsigned long calls, injected, partial;

static unsigned long env(const char *k, unsigned long def)
{
	const char *s = getenv(k);

	return s && *s ? strtoul(s, NULL, 10) : def;
}

int sendmmsg(int fd, struct mmsghdr *m, unsigned n, int f)
{
	static int (*real)(int, struct mmsghdr *, unsigned, int);
	unsigned long c = ++calls, every = env("FAIL_EVERY", 0),
		      part = env("FAIL_PARTIAL", 0);

	if (!real)
		real = (int (*)(int, struct mmsghdr *, unsigned, int))dlsym(RTLD_NEXT, "sendmmsg");
	if (every && c % every == 0) {
		injected++;
		errno = (int)env("FAIL_ERRNO", EAGAIN);
		return -1;
	}
	if (part && n > 1 && c % part == 0) {
		partial++;
		return real(fd, m, n / 2, f);
	}
	return real(fd, m, n, f);
}

__attribute__((destructor)) static void fin(void)
{
	fprintf(stderr, "failinject: %lu errors, %lu partial sends in %lu calls\n",
		(unsigned long)injected, (unsigned long)partial, (unsigned long)calls);
}
