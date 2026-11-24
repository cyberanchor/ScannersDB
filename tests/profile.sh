#!/usr/bin/env bash
# profile.sh [BIN] [MOCK-ARGS...] - profile a /16 PTR sweep against mockdns.
#
#   1. built-in profile (--profile): time per thread and event
#   2. Chrome trace (--trace): open profile.trace.json in ui.perfetto.dev
#   3. perf stat: CPU split user/kernel, context switches, page faults
#   4. perf record + report, when sampling is allowed (perf_event_paranoid
#      <= 1, or sudo without a password and no lockdown); otherwise skipped
#
# BIN defaults to build-prof/dnsfast (make prof). Output goes to ./profile/.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(readlink -f "${1:-$HERE/../build-prof/dnsfast}"); shift || true
MOCKARGS=${*:--H 3}
OUT=$PWD/profile; mkdir -p "$OUT"
"$HERE/mockdns" -p 15353 $MOCKARGS 2>"$OUT/mock.log" & MP=$!
trap 'kill -INT $MP 2>/dev/null; wait $MP 2>/dev/null' EXIT
sleep 0.3
RUN=("$BIN" ptr 10.0.0.0/16 -r 127.0.0.1:15353 --resolver-rate 0 --no-auth -q --force)

echo "== built-in profile + trace"
"${RUN[@]}" -o "$OUT/out.txt" --profile --trace "$OUT/profile.trace.json"

SUDO=""
paranoid=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo 3)
if ! command -v perf >/dev/null; then
    echo "== perf not installed: skipping perf stat/record"; exit 0
fi
[ "$paranoid" -gt 1 ] && [ "$(id -u)" != 0 ] && sudo -n true 2>/dev/null && SUDO="sudo -n"
echo "== perf stat${SUDO:+ (via sudo, perf_event_paranoid=$paranoid)}"
$SUDO perf stat -e task-clock,context-switches,cpu-migrations,page-faults \
    "${RUN[@]}" -o "$OUT/out.txt" 2>&1 | grep -E "task-clock|switches|migrations|faults|elapsed|user|sys"
echo "== perf record"
$SUDO perf record -q -e cpu-clock -F 4999 -g -o "$OUT/perf.data" "${RUN[@]}" -o "$OUT/out.txt" 2>/dev/null
[ -n "$SUDO" ] && $SUDO chown "$(id -u):$(id -g)" "$OUT/perf.data" "$OUT"/out.txt* 2>/dev/null
if perf report -i "$OUT/perf.data" --stdio --no-children --sort dso,sym 2>/dev/null | grep -qE '^\s+[0-9]'; then
    perf report -i "$OUT/perf.data" --stdio --no-children --sort dso,sym 2>/dev/null | grep -E '^\s+[0-9]' | head -30
else
    echo "   no samples: sampling is blocked here (kernel lockdown, SELinux or no PMU);"
    echo "   use the built-in profile above, or build with 'make gprof' and run gprof"
fi
