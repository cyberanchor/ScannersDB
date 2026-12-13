#!/usr/bin/env bash
# chaos.sh [BIN] [ROUNDS] - random data against every input of dnsfast.
#
#   K1 every command against a mock that damages 30 % of its replies
#      (mockdns -R: garbage with the right id, cut short, bit flips, huge
#      counts, pointer loops, random flags, junk, duplicates, short TCP),
#      and the pipelined TCP path against an authoritative mock that slips
#      every UDP query and damages its TCP answers
#   K2 random bytes as every input file: names, wordlist, zones, ranges,
#      excludes, resolvers, wildcard zones, patterns, a damaged checkpoint
#      and a damaged .lost before --resume
#   K3 random command lines built from the real option table
#
# PARTS="K1 K4" runs only those parts (default: all).
# BIN defaults to the ASan+UBSan build (build-trace/dnsfast); tests/
# memcheck.sh chaos runs the same under Valgrind. A run fails on a sanitizer
# report, a crash (signal), a hang (timeout), an exit code other than
# 0/1/2/130/141, a JSON line that does not parse, or an output name that
# was not in the input.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(readlink -f "${1:-$HERE/../build-trace/dnsfast}")
ROUNDS=${2:-40}
WRAP=${WRAP:-}
MOCK=$HERE/mockdns
P1=15421 P2=15422 P3=15423 P4=15424 R=127.0.0.1:15421
PARTS=${PARTS:-K1 K2 K3 K4}
want() { case " $PARTS " in *" $1 "*) return 0;; esac; return 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsfast-chaos.XXXXXX"); cd "$W" || exit 1
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null; cd /; rm -rf "$W"' EXIT
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=1:strict_string_checks=1:detect_stack_use_after_return=1}
export UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}
FAIL=0 RUNS=0
seed=${SEED:-$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')}
echo "chaos: seed $seed, $ROUNDS rounds, $BIN"
RANDOM=$((seed % 32768))

mock() { "$MOCK" -p "$1" "${@:2}" 2>>mock.log & pids+=($!); sleep 0.3; }
# run NAME TIMEOUT ARGS...: one dnsfast run with every check
run() {
    local name=$1 to=$2 rc; shift 2
    RUNS=$((RUNS + 1))
    timeout -s KILL "$to" $WRAP "$BIN" "$@" > out.txt 2> err.txt < "${STDIN:-/dev/null}"; rc=$?
    local why=""
    if [ $rc = 137 ] && [ -z "${HANG_OK:-}" ]; then why="hang (killed after $to s)"
    elif grep -qE 'AddressSanitizer|UndefinedBehaviorSanitizer|runtime error|LeakSanitizer|invariant|DBG_ASSERT|dbg_fail' err.txt; then why="sanitizer/invariant"
    elif [ $rc -gt 128 ] && [ $rc != 130 ] && [ $rc != 141 ] && ! { [ $rc = 137 ] && [ -n "${HANG_OK:-}" ]; }; then why="signal $((rc - 128))"
    elif ! { [ $rc = 0 ] || [ $rc = 1 ] || [ $rc = 2 ] || [ $rc = 130 ] || [ $rc = 141 ]; }; then why="exit $rc"
    elif [ -n "${JSON:-}" ] && ! python3 -I -c '
import json,sys
for l in open("out.txt", errors="strict"):
    json.loads(l)' 2>/dev/null; then why="invalid JSON line"
    elif [ -n "${NAMES:-}" ] && [ -s out.txt ] && ! python3 -I -c '
import json,sys
want = set(x.strip().lower().rstrip(".") for x in open(sys.argv[1]) if x.strip())
for l in open("out.txt"):
    if not l.startswith("{"): continue   # text: column 1 is the record owner (CNAME targets too)
    h = json.loads(l).get("host")
    if h and h.lower() not in want: sys.exit("unknown name " + h)' "$NAMES" 2>>err.txt; then why="output name not in the input"
    fi
    if [ -n "$why" ]; then
        FAIL=$((FAIL + 1))
        echo "  FAIL $name: $why (rc $rc): $*"
        grep -m8 -E 'ERROR|SUMMARY|runtime error|#[0-9] |invariant|unknown name' err.txt | sed 's/^/    /'
        mkdir -p "$HERE/../build-trace/chaos-fail"; cp out.txt err.txt "$HERE/../build-trace/chaos-fail/" 2>/dev/null
    fi
    return 0
}
rbytes() { head -c "$1" /dev/urandom; }
# lines that look almost right: valid pieces mixed with random junk
rlines() {
    python3 -I - "$1" "$2" <<'EOF'
import random, sys, os
kind, n = sys.argv[1], int(sys.argv[2])
r = random.Random(os.urandom(8))
def junk(k):
    return ''.join(chr(r.choice([r.randrange(1, 256), r.randrange(32, 127)])) for _ in range(k))
def name():
    labels = [r.choice(['h' + str(r.randrange(99999)), 'www', 'a' * r.randrange(1, 70), junk(r.randrange(1, 9)),
                        '', '-', '*', 'xn--' + junk(3), '\\.', '_dmarc']) for _ in range(r.randrange(1, 6))]
    return '.'.join(labels) + r.choice(['.lab.test', '.lab.test.', '.wild.test', '', '..', '.' * 3])
def ip():
    o = [str(r.choice([r.randrange(256), r.randrange(1000), -1, '0x1f', '010', ''])) for _ in range(r.choice([3, 4, 4, 4, 5]))]
    return '.'.join(o) + r.choice(['', '/' + str(r.randrange(-1, 40)), '/24', '/', '-10.0.0.9', ' ', '\t#c'])
out = []
for _ in range(n):
    x = r.random()
    if x < 0.08:
        out.append(junk(r.randrange(0, 300)))
    elif kind == 'names':
        out.append(name())
    elif kind == 'ranges':
        out.append(ip())
    elif kind == 'resolvers':
        out.append(ip().split('/')[0] + r.choice(['', ':15421', ':0', ':99999', ':53x', ':']))
    elif kind == 'words':
        out.append(r.choice(['h' + str(r.randrange(999)), 'www', junk(r.randrange(1, 12)), 'a.b', '']))
    if r.random() < 0.05:
        out.append('#' + junk(10))
end = r.choice(['\n', '\r\n', '\n\n', ''])
sys.stdout.buffer.write(end.join(out).encode('latin-1', 'replace') + (b'\n' if r.random() < .8 else b''))
EOF
}

# ---------------------------------------------------------------- K1
if want K1; then
echo "K1 damaged replies (mock -R 30), RFC breakers (mock -M -R 20)"
mock $P1 -H 3 -R 30; mock $P2 -H 3 -A -R 30; mock $P3 -M -R 20
mock $P4 -H 3 -A -R 30 -r 1 -y -k 40
awk 'BEGIN{for(i=0;i<1500;i++) printf "h%05d.lab.test\n", i; print "big.lab.test"; print "many.lab.test"; print "types.lab.test"; print "cname.lab.test"; print "x.wild.test"}' > names.txt
# a text line's first column is the record owner: CNAME targets are legal
{ cat names.txt; echo target.lab.test; } > owners.txt
FAST="-r $R --resolver-rate 0 --timeout 150 --max-timeout 400 --retries 3 -q"
for j in "" -j; do
    JSON=$j NAMES=owners.txt run K1-resolve-$j 120 resolve -l names.txt -T A,AAAA,TXT,MX,CAA,SRV,SOA,NS,CNAME,PTR,ANY $FAST $j --rcode NOERROR,NODATA,NXDOMAIN,SERVFAIL,REFUSED,TIMEOUT
    JSON=$j run K1-ptr-auth-$j 120 ptr 10.1.0.0/22 10.2.5.0/24 -r $R --resolver-rate 0 --auth-port $P2 --auth-rate 0 --timeout 150 --max-timeout 400 -q $j
    JSON=$j run K1-ptr-pipe-$j 120 ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port $P4 --auth-rate 0 --timeout 150 --max-timeout 400 -q $j
    JSON=$j run K1-ptr-$j 120 ptr 10.0.0.0/20 $FAST --no-auth $j --passes 2
    printf 'real\nwww\nmail\napi\nfoo\nh1\nh2\nh3\nh4\n' > w.txt
    JSON=$j run K1-brute-$j 120 brute -w w.txt -d wild.test,lab.test $FAST $j
    JSON=$j run K1-gen-$j 120 gen -f 'h%04x.lab.test' -e 3000 $FAST $j
    JSON=$j run K1-wildcard-$j 120 wildcard lab.test wild.test nx.test $FAST $j
done
run K1-resolvers 120 resolvers 127.0.0.1:$P1,127.0.0.1:$P2,127.0.0.1:15499 --baseline $R --timeout 300 --max-timeout 500 -q
rm -f o.txt*; run K1-job 120 ptr 10.0.0.0/20 $FAST --no-auth -o o.txt --passes 3
run K1-tcp 120 resolve -l names.txt -T TXT $FAST --no-edns
printf '%s.bad.test\n' ttl poison class chain dup loop badvers any tcpedns nxsoa opt2 optan alen opcode qr fwd hdrptr long cnjunk > bad.txt
# owners a correct reply may print: the CNAME chain names
{ cat bad.txt; printf '%s.bad.test\n' c1 c2 l2; } > badown.txt
for j in "" -j; do
    JSON=$j NAMES=badown.txt run K1-rfc-$j 120 resolve -l bad.txt -T A,ANY,TXT,SOA,CNAME -r 127.0.0.1:$P3 --resolver-rate 0 --timeout 150 --max-timeout 400 --retries 2 -q $j --all
    JSON=$j NAMES=badown.txt run K1-rfc-tcp-$j 120 resolve -l bad.txt -T TXT -r 127.0.0.1:$P3 --resolver-rate 0 --timeout 150 --max-timeout 400 --retries 2 -q $j --no-edns
done
kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null; pids=()
fi

# ---------------------------------------------------------------- K2
if want K2; then
echo "K2 random input files ($ROUNDS rounds)"
mock $P1 -H 3
for i in $(seq "$ROUNDS"); do
    rlines names $((RANDOM % 400)) > n.txt
    rlines words $((RANDOM % 100)) > w.txt
    rlines names $((RANDOM % 6)) > z.txt
    rlines ranges $((RANDOM % 60)) > c.txt
    rlines ranges $((RANDOM % 20)) > x.txt
    { echo "$R"; rlines resolvers $((RANDOM % 8)); } > r.txt
    run K2-resolve-$i 60 resolve -l n.txt -r r.txt --resolver-rate 0 --timeout 150 --max-timeout 300 -q -j
    run K2-names-bytes-$i 60 resolve -l <(rbytes $((RANDOM * 3))) -r $R --resolver-rate 0 --timeout 150 -q
    run K2-brute-$i 60 brute -w w.txt -d z.txt -r $R --resolver-rate 0 --timeout 150 --max-timeout 300 -q
    run K2-cidr-$i 30 cidr -i c.txt -x x.txt -q
    run K2-cidr-count-$i 30 cidr -i c.txt --count -q
    run K2-cidr-bytes-$i 30 cidr <(rbytes 2000) -q
    run K2-ptr-$i 60 ptr -i c.txt -x x.txt -r $R --resolver-rate 0 --no-auth --timeout 150 --max-timeout 300 -q --passes 1
    run K2-wildcard-$i 60 wildcard -l z.txt -r $R --resolver-rate 0 --timeout 150 -q
    run K2-resolvers-$i 60 resolvers -l r.txt --baseline $R --timeout 200 --max-timeout 300 -q
    run K2-wzones-$i 60 resolve -l n.txt --wildcard-zones z.txt -r $R --resolver-rate 0 --timeout 150 -q
    pat=$(rbytes 40 | tr -d '\0\n' | head -c $((RANDOM % 40)))
    run K2-gen-$i 60 gen -f "x${pat}%0$((RANDOM % 12))x.lab.test" -e $((RANDOM % 500)) -r $R --resolver-rate 0 --timeout 150 -q
    run K2-gen2-$i 60 gen -f "$(rlines names 1 | head -1)%x" -s $((RANDOM)) -e $((RANDOM * 2)) -r $R --resolver-rate 0 --timeout 150 -q
    # an interrupted job, its checkpoint and .lost damaged, then --resume
    rm -f j.txt*
    timeout -s INT 0.$((RANDOM % 9 + 1)) $WRAP "$BIN" ptr 10.0.0.0/18 -r $R --resolver-rate 0 --no-auth -q -o j.txt 2>/dev/null
    [ -f j.txt.ckpt ] && case $((RANDOM % 4)) in
        0) rbytes $((RANDOM % 300)) > j.txt.ckpt;;
        1) head -c $((RANDOM % 60)) j.txt.ckpt > t && mv t j.txt.ckpt;;
        2) sed -i "s/[0-9]/$((RANDOM % 10))/$((RANDOM % 5 + 1))" j.txt.ckpt;;
        3) printf '%s\n' "$(cat j.txt.ckpt)" "$(rbytes 50 | tr -d '\0')" > j.txt.ckpt;;
    esac
    [ -f j.txt.lost ] && rbytes $((RANDOM % 500)) >> j.txt.lost
    run K2-resume-$i 120 ptr 10.0.0.0/18 -r $R --resolver-rate 0 --no-auth -q -o j.txt --resume
    run K2-lost-input-$i 60 resolve -l j.txt.lost -r $R --resolver-rate 0 --timeout 150 -q
done
fi

# ---------------------------------------------------------------- K3
if want K3; then
[ ${#pids[@]} = 0 ] && mock $P1 -H 3
[ -f n.txt ] || : > n.txt
echo "K3 random command lines ($ROUNDS x 10)"
mapfile -t OPTS < <("$BIN" --help 2>&1 | grep -oE -- '--[a-z][a-z0-9-]+' | sort -u)
CMDS=(resolve brute gen ptr wildcard resolvers cidr asn cpu version help bogus)
VALS=(0 1 -1 2 3 15 99999999999999999999 1e9 0.5 nan inf "" " " , ,, A,MX "A,BOGUS" NXDOMAIN,servfail
      10.0.0.0/30 "$R" 127.0.0.1:0 "127.0.0.1:$P1" n.txt w.txt c.txt /nonexistent /dev/null - "%08x" "%" "%%" "x%99x"
      lab.test "h%04x.lab.test" "[" "(a|" ".*" auto scalar sse2 avx2 avx512 first union ripestat,bogus)
for i in $(seq $((ROUNDS * 10))); do
    args=("${CMDS[RANDOM % ${#CMDS[@]}]}")
    for k in $(seq $((RANDOM % 7))); do
        o=${OPTS[RANDOM % ${#OPTS[@]}]}
        case $o in --resume|--force|--help) continue;; esac
        args+=("$o")
        [ $((RANDOM % 3)) != 0 ] && args+=("${VALS[RANDOM % ${#VALS[@]}]}")
    done
    # never let a random line reach the network: only the mock as server
    case ${args[0]} in
    asn) args+=(--net-timeout 1 --sources bogus);;
    resolvers) args+=(--baseline "$R");;
    esac
    args+=(-r "$R" --timeout 100 --max-timeout 200 --retries 1 -q)
    # a random line may legitimately ask for a billion names: a kill after
    # 30 s is not a finding here, a sanitizer report before it still is
    HANG_OK=1 STDIN=n.txt run K3-$i 30 "${args[@]}"
done
fi
kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null; pids=()
if want K4; then
echo "K4 bench and cpu"
run K4-cpu 60 cpu
run K4-bench 600 bench
run K4-bench-pipeline 600 bench pipeline -e 20000 -j
fi
echo "chaos: $RUNS runs, $FAIL failed (seed $seed)"
[ $FAIL = 0 ]
