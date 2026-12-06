#!/usr/bin/env bash
# perf.sh [SIZE...] - throughput and CPU cost: dnsfast vs massdns vs dnsx.
#
# SIZE is a prefix length of 10.0.0.0 (16 = 65536 PTR, 12 = 1048576).
# For every tool: wall time, the tool's own CPU (user/sys), context
# switches, and syscalls per query (perf trace -s), against mockdns
# (batched, every 3rd address has a PTR). Needs perf; with
# perf_event_paranoid > 1 it uses sudo -n when that works.
# TOOLS="dnsfast massdns+b" limits the set; DNSFAST=path picks the binary;
# NOTRACE=1 skips the perf trace pass (slow for tools with many syscalls).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
DF=${DNSFAST:-$HERE/../dnsfast}
MASSDNS=${MASSDNS:-$HOME/bin/massdns}
DNSX=${DNSX:-$HOME/bin/dnsx}
TOOLS=${TOOLS:-dnsfast massdns massdns+b dnsx}
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsfast-perf.XXXXXX")
trap 'kill -INT $MP 2>/dev/null; wait $MP 2>/dev/null; ${SUDO:-} rm -rf "$W"' EXIT
SUDO=""
[ "$(cat /proc/sys/kernel/perf_event_paranoid)" -gt 1 ] && [ "$(id -u)" != 0 ] && SUDO="sudo -n"
"$HERE/mockdns" -p 15353 -H 3 2>"$W/mock.log" & MP=$!; sleep 0.3
echo 127.0.0.1:15353 > "$W/res.txt"
for P in ${*:-16}; do
    N=$((1 << (32 - P)))
    awk -v n=$N 'BEGIN{for(i=0;i<n;i++) printf "%d.%d.%d.10.in-addr.arpa\n", i%256, int(i/256)%256, int(i/65536)}' > "$W/names.txt"
    awk -v n=$N 'BEGIN{for(i=0;i<n;i++) printf "10.%d.%d.%d\n", int(i/65536), int(i/256)%256, i%256}' > "$W/ips.txt"
    want=$(awk -v n=$N 'BEGIN{b=167772160; c=0; for(i=0;i<n;i++) if((b+i)%3==0) c++; print c}')
    echo "10.0.0.0/$P: $N queries, $want PTR expected"
    printf '  %-10s %8s %8s %8s %8s %9s %9s %11s\n' tool found wall_s user_s sys_s cpu_us/q ctxsw syscalls/q
    for T in $TOOLS; do
        case $T in
        dnsfast)   cmd=("$DF" ptr 10.0.0.0/$P -r 127.0.0.1:15353 --resolver-rate 0 --no-auth -q --passes 1 --force -o "$W/out")
                   cnt() { cut -f1 "$W/out" | sort -u | wc -l; };;
        massdns)   cmd=("$MASSDNS" -q -r "$W/res.txt" -t PTR -o S -w "$W/out" "$W/names.txt")
                   cnt() { grep -c ' PTR ' "$W/out"; };;
        massdns+b) cmd=("$MASSDNS" -q -r "$W/res.txt" -t PTR -o S --rcvbuf 8388608 --sndbuf 8388608 -w "$W/out" "$W/names.txt")
                   cnt() { grep -c ' PTR ' "$W/out"; };;
        dnsx)      [ "$P" -lt 16 ] && { printf '  %-10s skipped (too slow above /16)\n' dnsx; continue; }
                   cmd=("$DNSX" -l "$W/ips.txt" -ptr -resp-only -silent -nc -r 127.0.0.1:15353 -o "$W/out")
                   cnt() { sort -u "$W/out" | wc -l; };;
        esac
        $SUDO rm -f "$W"/out*
        LC_ALL=C $SUDO perf stat -e task-clock,context-switches -o "$W/stat" "${cmd[@]}" >/dev/null 2>"$W/err"
        $SUDO chown -R "$(id -u)" "$W" 2>/dev/null
        found=$(cnt)
        tc=$(awk '/task-clock/{gsub(",","",$1); print $1}' "$W/stat"); cs=$(awk '/context-switches/{gsub(",","",$1); print $1}' "$W/stat")
        wall=$(awk '/seconds time elapsed/{print $1}' "$W/stat"); us=$(awk '/seconds user/{print $1}' "$W/stat"); sy=$(awk '/seconds sys/{print $1}' "$W/stat")
        sc=0
        if [ -z "${NOTRACE:-}" ]; then
            $SUDO rm -f "$W"/out*
            $SUDO perf trace -s -o "$W/trace" "${cmd[@]}" >/dev/null 2>&1
            $SUDO chown -R "$(id -u)" "$W" 2>/dev/null
            sc=$(awk '$2 ~ /^[0-9]+$/ && $1 ~ /^[a-z_0-9]+$/ {s+=$2} END{print s+0}' "$W/trace")
        fi
        printf '  %-10s %8s %8.2f %8.2f %8.2f %9.2f %9s %11.2f\n' "$T" "$found" "$wall" "$us" "$sy" \
            "$(awk -v t="$tc" -v n=$N 'BEGIN{print t*1000/n}')" "$cs" "$(awk -v s="$sc" -v n=$N 'BEGIN{print s/n}')"
    done
done
