/*
 * failinject.c - LD_PRELOAD shim for sendmmsg(2) failure paths.
 *
 *   FAIL_EVERY=N    every N-th call fails with FAIL_ERRNO (default EAGAIN)
 *   FAIL_ERRNO=E    errno number to inject (11 EAGAIN, 105 ENOBUFS, 1 EPERM)
 *   FAIL_PARTIAL=N  every N-th call sends only half of the batch
 *
 *   FAKE_HOSTS=H=P,...  getaddrinfo(H, ...) resolves to 127.0.0.1 port P, so
 *                  asn can be tested against local fake servers (S40)
 *
 * Prints how many failures it injected when the process exits.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <netdb.h>
#include <string.h>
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

int getaddrinfo(const char *node, const char *service,
		const struct addrinfo *hints, struct addrinfo **res)
{
	static int (*real)(const char *, const char *, const struct addrinfo *,
			   struct addrinfo **);
	const char *m = getenv("FAKE_HOSTS");
	size_t nl = node ? strlen(node) : 0;

	if (!real)
		real = (int (*)(const char *, const char *, const struct addrinfo *,
				struct addrinfo **))dlsym(RTLD_NEXT, "getaddrinfo");
	for (const char *p = m; p && nl && *p; p = strchr(p, ',') ? strchr(p, ',') + 1 : NULL) {
		if (!strncmp(p, node, nl) && p[nl] == '=') {
			char port[8];
			size_t pl = strcspn(p + nl + 1, ",");

			if (pl >= sizeof(port))
				break;
			memcpy(port, p + nl + 1, pl);
			port[pl] = 0;
			return real("127.0.0.1", port, hints, res);
		}
	}
	return real(node, service, hints, res);
}

__attribute__((destructor)) static void fin(void)
{
	if (!calls)
		return;
	fprintf(stderr, "failinject: %lu errors, %lu partial sends in %lu calls\n",
		(unsigned long)injected, (unsigned long)partial, (unsigned long)calls);
}
