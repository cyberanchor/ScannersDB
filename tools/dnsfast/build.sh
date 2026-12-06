#!/bin/sh
# Build dnsfast and optionally test and install it.
#
# usage: tools/dnsfast/build.sh [--pgo] [--no-tls] [--test] [--install [PREFIX]]
#
#   (none)       release build: -O3 + LTO, FORTIFY_SOURCE=2, PIE, full RELRO  -> tools/dnsfast/dnsfast
#   --pgo        release + profile-guided optimisation (trained against the bundled mock server)
#   --no-tls     no OpenSSL; `dnsfast asn` then uses only the whois sources (radb, ntt, ripe)
#   --test       unit tests + the 42 offline scenarios against the mock server (make test)
#   --install    copy the binary to PREFIX/bin (default ~/.local/bin)
#
# Needs: x86-64, gcc or clang (CC=clang), GNU make, glibc with pthreads; OpenSSL headers unless --no-tls
# (dnf install gcc make openssl-devel / apt install build-essential libssl-dev).
set -eu
cd "$(dirname "$0")"

target=all tls= test=0 install=0 prefix="$HOME/.local"
while [ $# -gt 0 ]; do
    case $1 in
    --pgo) target=pgo ;;
    --no-tls) tls="NO_TLS=1" ;;
    --test) test=1 ;;
    --install)
        install=1
        if [ $# -gt 1 ] && [ "${2#-}" = "$2" ]; then prefix=$2; shift; fi ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "build.sh: unknown option $1 (see --help)" >&2; exit 1 ;;
    esac
    shift
done

case $(uname -m) in
x86_64|amd64) ;;
*) echo "build.sh: dnsfast has x86-64 inline asm; $(uname -m) is not supported" >&2; exit 1 ;;
esac
for t in make "${CC:-cc}"; do
    command -v "$t" >/dev/null 2>&1 || { echo "build.sh: $t not found" >&2; exit 1; }
done
if [ -z "$tls" ] && ! printf '#include <openssl/ssl.h>\n' | "${CC:-cc}" -E -x c - >/dev/null 2>&1; then
    echo "build.sh: OpenSSL headers not found; install openssl-devel / libssl-dev or use --no-tls" >&2
    exit 1
fi

jobs=$(nproc 2>/dev/null || echo 1)
# The tests build the release binary and copy it to ./dnsfast, so they run first and the
# requested build (release or pgo) is the last one to write ./dnsfast.
# shellcheck disable=SC2086  # $tls is empty or one word
if [ "$test" = 1 ]; then make -j"$jobs" test $tls; fi
# shellcheck disable=SC2086
make -j"$jobs" $target $tls
if [ "$install" = 1 ]; then
    install -D -m 0755 dnsfast "$prefix/bin/dnsfast"
    echo "installed $prefix/bin/dnsfast"
fi
./dnsfast version
