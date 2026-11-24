#!/usr/bin/env bash
# scenarios.sh BIN [S1 S2 ...] - end-to-end tests of dnsfast against mockdns.
#
# Every scenario computes its exact expected result from the mock's rules
# (see the header of mockdns.c) and prints PASS or FAIL with the numbers.
# Mock ports 15353.. (5353 is the mDNS port and blocked by SELinux here).
# WRAP="setarch x86_64 -R" runs every dnsfast invocation through a wrapper
# (the TSan build needs ASLR off on high-entropy-ASLR kernels).
set -u
WRAP=${WRAP:-}
BIN=$(readlink -f "$1"); shift
HERE=$(cd "$(dirname "$0")" && pwd)
MOCK=$HERE/mockdns
FI=$HERE/failinject.so
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsfast-scen.XXXXXX")
trap 'for p in $(jobs -p); do kill -INT $p 2>/dev/null; done; wait 2>/dev/null; rm -rf "$W"' EXIT
cd "$W"
R=127.0.0.1:15353
PASS=0 FAIL=0
pids=()

mock() { local port=$1; shift; "$MOCK" -p "$port" "$@" 2>>"$W/mock.$port.log" & pids+=($!); sleep 0.3; }
unmock() { for p in "${pids[@]}"; do kill -INT "$p" 2>/dev/null; wait "$p" 2>/dev/null; done; pids=(); }
ok() { if [ "$1" = 1 ]; then PASS=$((PASS + 1)); echo "  PASS $2"; else FAIL=$((FAIL + 1)); echo "  FAIL $2"; fi; }
uniq1() { cut -f1 "$1" 2>/dev/null | sort -u | wc -l; }
nlines() { [ -f "$1" ] && wc -l < "$1" || echo 0; }
py() { python3 -I -c "$@"; }
# count of ip in 10.0.0.0/len with predicate (python expression over ip)
count() { py "b=167772160;n=1<<(32-$1);print(sum(1 for ip in range(b,b+n) if $2))"; }
clean() { rm -f o.txt o.txt.*; }
D() { $WRAP "$BIN" "$@"; }
FAST="-r $R --resolver-rate 0 --no-auth -q"

want="${*:-S1 S2 S3 S4 S5 S6 S7 S8 S9 S10 S11 S12 S13 S14 S15 S16 S17 S18 S19 S20}"
for S in $want; do
case $S in
S1) echo "S1 clean /16"; mock 15353 -H 3; clean
    D ptr 10.0.0.0/16 $FAST -o o.txt; rc=$?
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && [ ! -e o.txt.lost ] && [ ! -e o.txt.ckpt ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/21845, no .lost, no .ckpt"; unmock;;
S2) echo "S2 two transient SERVFAILs for ip%7==3"; mock 15353 -H 3 -F 7; clean
    D ptr 10.0.0.0/16 $FAST -o o.txt; rc=$?
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && echo 1)" "rc=$rc names=$(uniq1 o.txt)/21845"; unmock;;
S3) w_lost=$(count 16 "ip%11==1 or ip%5==2"); w_names=$(count 16 "ip%3==0 and not (ip%11==1 or ip%5==2)")
    echo "S3 permanent SERVFAIL ip%11==1 + never answered ip%5==2"; mock 15353 -H 3 -S 11 -x 5; clean
    D ptr 10.0.0.0/16 $FAST --passes 1 --retries 2 --timeout 200 --max-timeout 300 -o o.txt; rc=$?
    ok "$([ $rc = 2 ] && [ "$(uniq1 o.txt)" = "$w_names" ] && [ "$(nlines o.txt.lost)" = "$w_lost" ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w_names lost=$(nlines o.txt.lost)/$w_lost"; unmock;;
S4) echo "S4 resolver drops everything over 20000 q/s (AIMD must adapt)"; mock 15353 -H 3 -r 20000; clean
    D ptr 10.0.0.0/16 $FAST -o o.txt; rc=$?
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && echo 1)" "rc=$rc names=$(uniq1 o.txt)/21845"; unmock;;
S5) echo "S5 10% random loss"; mock 15353 -H 3 -l 10; clean
    D ptr 10.0.0.0/16 $FAST -o o.txt; rc=$?
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && echo 1)" "rc=$rc names=$(uniq1 o.txt)/21845"; unmock;;
S6) echo "S6 every answer 1.5 s late, timeout 1 s (late answers must count)"; mock 15353 -H 3 -D 1500; clean
    t0=$(date +%s%N); D ptr 10.0.0.0/20 $FAST --timeout 1000 -o o.txt; rc=$?; t=$(( ($(date +%s%N) - t0) / 1000000 ))
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 1365 ] && [ $t -lt 8000 ] && echo 1)" "rc=$rc names=$(uniq1 o.txt)/1365 in ${t} ms"; unmock;;
S7) echo "S7 --rate 4000 on /18 (16384 queries, want ~4.1 s)"; mock 15353 -H 3; clean
    t0=$(date +%s%N); D ptr 10.0.0.0/18 $FAST --rate 4000 -o o.txt; rc=$?; t=$(( ($(date +%s%N) - t0) / 1000000 ))
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 5461 ] && [ $t -ge 3600 ] && [ $t -le 5500 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/5461 in ${t} ms"; unmock;;
S8|S9) sig=INT; [ $S = S9 ] && sig=KILL
    echo "$S SIG$sig mid-run, then --resume (answers 200 ms late)"; mock 15353 -H 3 -D 200; clean
    $WRAP "$BIN" ptr 10.0.0.0/16 $FAST --window 256 -o o.txt & P=$!; sleep 2.5; kill -$sig $P; wait $P; rc1=$?
    D ptr 10.0.0.0/16 $FAST -o o.txt 2>/dev/null; rc2=$?
    D ptr 10.0.0.0/16 $FAST -o o.txt --resume; rc3=$?
    dup=$(cut -f1 o.txt | sort | uniq -d | wc -l)
    ok "$([ $rc2 = 1 ] && [ $rc3 = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && [ ! -e o.txt.ckpt ] && echo 1)" \
       "first rc=$rc1, without --resume rc=$rc2 (refused), resume rc=$rc3, names=$(uniq1 o.txt)/21845, duplicates=$dup"; unmock;;
S10) w=$(py "print(sum(1 for ip in list(range(167837696,167837696+1024))+list(range(167904512,167904512+256)) if ip%3==0))")
    echo "S10 authoritative mode (/22 + /24), then a dead authoritative server"; mock 15353 -H 3; mock 15354 -H 3 -A; clean
    D ptr 10.1.0.0/22 10.2.5.0/24 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -o o.txt 2>&1 | grep -q "5 /24 go direct"; direct=$?
    n1=$(uniq1 o.txt); clean
    D ptr 10.1.0.0/22 10.2.5.0/24 -r $R --resolver-rate 0 --auth-port 15397 --auth-rate 0 --timeout 200 --max-timeout 400 -q -o o.txt; rc=$?
    ok "$([ $direct = 0 ] && [ "$n1" = "$w" ] && [ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && echo 1)" \
       "direct: names=$n1/$w; dead auth -> fallback: rc=$rc names=$(uniq1 o.txt)/$w"; unmock;;
S11) echo "S11 brute with a wildcard zone"; mock 15353 -H 3; clean
    printf 'real\nwww\nmail\napi\nfoo\nh1\nh2\nh3\n' > w.txt
    D brute -w w.txt -d wild.test,lab.test -r $R --resolver-rate 0 -q -o o.txt; rc=$?
    exp=$(for l in www mail api h1 h2 h3; do py "
h=0xcbf29ce484222325
for c in b'$l.lab.test': h=((h^c)*0x100000001b3)&0xffffffffffffffff
print('$l' if h%3==0 else '')"; done | grep -c .)
    got_wild=$(grep -c wild.test o.txt); got_lab=$(grep -c lab.test o.txt)
    ok "$([ $rc = 0 ] && [ "$got_wild" = 1 ] && grep -q "^real.wild.test" o.txt && [ "$got_lab" = "$exp" ] && echo 1)" \
       "rc=$rc wild.test lines=$got_wild/1 (only real.wild.test), lab.test lines=$got_lab/$exp"; unmock;;
S12) echo "S12 record types, CNAME chain, TC=1 -> TCP, JSON"; mock 15353 -H 3; clean
    printf 'types.lab.test\ncname.lab.test\n' > n.txt
    D resolve -l n.txt -T MX,TXT,CAA,SRV,AAAA,SOA,A -r $R -q -o o.txt; rc=$?
    echo big.lab.test | D resolve -T TXT -r $R -q > big.txt
    echo cname.lab.test | D resolve -j -r $R -q > j.json
    py "import json;d=json.loads(open('j.json').read());assert d['a']==['10.0.0.1'] and d['cname']==['target.lab.test']" 2>/dev/null; js=$?
    ok "$([ $rc = 0 ] && [ "$(nlines o.txt)" = 8 ] && [ "$(nlines big.txt)" = 12 ] && [ $js = 0 ] && echo 1)" \
       "rc=$rc records=$(nlines o.txt)/8, big TXT over TCP=$(nlines big.txt)/12, json ok=$([ $js = 0 ] && echo yes || echo no)"; unmock;;
S13) echo "S13 resolver validation (good, NXDOMAIN hijack, wrong answer, dead)"; mock 15353 -H 3; mock 15356 -N; mock 15357 -W
    D resolvers 127.0.0.1:15353,127.0.0.1:15356,127.0.0.1:15357,127.0.0.1:15399 --baseline $R \
      --timeout 300 --max-timeout 500 -q --report rep.txt -o good.txt; rc=$?
    ok "$([ $rc = 0 ] && [ "$(cat good.txt)" = "127.0.0.1:15353" ] && grep -q "15356.nxdomain-hijack" rep.txt && \
         grep -q "15357.wrong-answer" rep.txt && grep -q "15399.timeout" rep.txt && echo 1)" \
       "rc=$rc good=$(tr '\n' ' ' < good.txt)report: $(cut -f2 rep.txt | tr '\n' ' ')"; unmock;;
S14) echo "S14 sendmmsg: EAGAIN every 7th call, ENOBUFS, partial batches"; mock 15353 -H 3; clean
    export ASAN_OPTIONS="${ASAN_OPTIONS:-}:verify_asan_link_order=0"
    LD_PRELOAD=$FI FAIL_EVERY=7 FAIL_PARTIAL=5 D ptr 10.0.0.0/16 $FAST -o o.txt 2>fi.log; rc=$?
    n1=$(uniq1 o.txt); clean; LD_PRELOAD=$FI FAIL_EVERY=3 FAIL_ERRNO=105 D ptr 10.0.0.0/18 $FAST -o o2.txt 2>>fi.log; rc2=$?
    ok "$([ $rc = 0 ] && [ "$n1" = 21845 ] && [ $rc2 = 0 ] && [ "$(uniq1 o2.txt)" = 5461 ] && echo 1)" \
       "rc=$rc names=$n1/21845, ENOBUFS rc=$rc2 names=$(uniq1 o2.txt)/5461 ($(grep -h failinject fi.log | head -1))"; rm -f o2.txt*; unmock;;
S15) echo "S15 hostile PTR names (newline, space, 200 bytes, two records)"; mock 15355 -H 1 -E
    D ptr 10.0.0.66 10.0.0.77 10.0.0.88 -r 127.0.0.1:15355 --resolver-rate 0 --no-auth -q > evil.txt; rc=$?
    bad=$(awk -F'\t' 'NF!=2 || $2 ~ /[[:space:][:cntrl:]]/' evil.txt | wc -l)
    ok "$([ $rc = 0 ] && [ "$(nlines evil.txt)" = 4 ] && [ "$bad" = 0 ] && grep -q 'bad\\010host.x\\032y' evil.txt && echo 1)" \
       "rc=$rc lines=$(nlines evil.txt)/4, malformed lines=$bad"; unmock;;
S16) echo "S16 30% loss, --retries 1 --passes 5: later passes recover the losses"; mock 15353 -H 3 -l 30; clean
    D ptr 10.0.0.0/16 $FAST --retries 1 --timeout 150 --max-timeout 300 --passes 5 -o o.txt; rc=$?
    lost=$(nlines o.txt.lost); lost_hits=$( [ -f o.txt.lost ] && cut -f1 o.txt.lost | py "
import sys
print(sum(1 for l in sys.stdin if (lambda p: (p[0]<<24|p[1]<<16|p[2]<<8|p[3])%3==0)(list(map(int,l.split('.'))))))" || echo 0)
    ok "$([ "$(uniq1 o.txt)" = $((21845 - lost_hits)) ] && [ $lost -lt 50 ] && ! ls o.txt.lost.pass* >/dev/null 2>&1 && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt) + lost hits $lost_hits = 21845, lost=$lost, pass files cleaned"; unmock;;
S17) echo "S17 every SIMD tier gives the same output (gen, 20000 names)"; mock 15353 -H 3; ref=""
    same=1
    for t in scalar sse2 avx2 avx512; do
        $WRAP "$BIN" cpu | grep -q "tiers:.* $t" || continue
        D gen -f 'h%05x.lab.test' -s 0 -e 20000 -r $R --resolver-rate 0 --simd $t -q | sort > g.$t
        [ -z "$ref" ] && ref=g.$t
        cmp -s $ref g.$t || same=0
    done
    ok "$([ $same = 1 ] && [ "$(nlines $ref)" -gt 1000 ] && echo 1)" "tiers: $(ls g.* | sed 's/g\.//' | tr '\n' ' ')lines=$(nlines $ref)"; unmock;;
S18) echo "S18 no resolver answers: clear error within ~10 s"; clean
    t0=$(date +%s%N); D ptr 10.0.0.0/20 -r 127.0.0.1:15396 --resolver-rate 0 --no-auth -o o.txt 2> err.txt; rc=$?; t=$(( ($(date +%s%N) - t0) / 1000000 ))
    ok "$([ $rc = 1 ] && grep -q "no server answered" err.txt && [ $t -lt 13000 ] && echo 1)" "rc=$rc after ${t} ms";;
S19) echo "S19 output device full (ENOSPC)"; mock 15353 -H 3
    D ptr 10.0.0.0/18 $FAST -o /dev/full 2> err.txt; rc=$?
    ok "$([ $rc = 1 ] && grep -q "No space left" err.txt && echo 1)" "rc=$rc: $(grep -m1 -o 'writing.*device' err.txt)"; unmock;;
S20) echo "S20 command line validation"
    D ptr 10.0.0.0/24 --wordlist x 2>/dev/null; a=$?
    D resolve --bogus 2>/dev/null; b=$?
    D gen -f 'x%q.test' -e 5 2>/dev/null; c=$?
    D ptr 10.0.0.0/24 --resume 2>/dev/null; d=$?
    ok "$([ $a = 1 ] && [ $b = 1 ] && [ $c = 1 ] && [ $d = 1 ] && echo 1)" "inapplicable=$a unknown=$b bad pattern=$c resume without -o=$d";;
*) echo "unknown scenario $S";;
esac
done
echo "scenarios: $PASS passed, $FAIL failed"
[ $FAIL = 0 ]
