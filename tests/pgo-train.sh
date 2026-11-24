#!/usr/bin/env bash
# pgo-train.sh BIN - training workload for profile-guided optimisation:
# the pipeline benchmark (text and JSON) plus real sweeps through the
# engine against mockdns, so both the user-space path and the event loop
# are profiled. Uses ports 15363.
set -eu
BIN=$(readlink -f "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsfast-pgo.XXXXXX")
"$HERE/mockdns" -p 15363 -H 3 2>/dev/null & MP=$!
trap 'kill -INT $MP 2>/dev/null; wait $MP 2>/dev/null || true; rm -rf "$W"' EXIT
sleep 0.3
R="-r 127.0.0.1:15363 --resolver-rate 0 -q"
"$BIN" bench pipeline -e 1000000 >/dev/null
"$BIN" bench pipeline -j -e 500000 >/dev/null
"$BIN" ptr 10.0.0.0/16 $R --no-auth -o "$W/a" --passes 1
"$BIN" ptr 10.0.0.0/18 $R --no-auth -j -o "$W/b" --passes 1
"$BIN" gen -f 'h%05x.lab.test' -e 30000 $R > /dev/null
printf 'types.lab.test\ncname.lab.test\nbig.lab.test\n' | "$BIN" resolve -T A,MX,TXT,SOA,CAA,SRV $R > /dev/null
echo "pgo-train: done"
