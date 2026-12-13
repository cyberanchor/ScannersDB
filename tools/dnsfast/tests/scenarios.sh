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
# wait (at most 30 s) until process $1 catches SIGINT: a background job of a script starts
# with SIGINT ignored, so a Ctrl-C sent before dnsfast installs its handler is lost (that
# takes ~0.6 s under Valgrind). Before the exec, $1 is still this shell; gone or a zombie: 1.
armed() { local i c sh; sh=$(readlink /proc/$$/exe)
    for i in $(seq 1 600); do
        c=$(awk '/^State:/ {z = $2 == "Z"} /^SigCgt:/ {c = $2} END {print z ? "Z" : c}' /proc/$1/status 2>/dev/null) || return 1
        [ "$c" = Z ] && return 1
        [ -n "$c" ] && [ $(( 0x$c & 2 )) != 0 ] && [ "$(readlink /proc/$1/exe)" != "$sh" ] && return 0
        sleep 0.05
    done; return 1; }
# count of ip in 10.0.0.0/len with predicate (python expression over ip)
count() { py "b=167772160;n=1<<(32-$1);print(sum(1 for ip in range(b,b+n) if $2))"; }
clean() { rm -f o.txt o.txt.*; }
D() { $WRAP "$BIN" "$@"; }
FAST="-r $R --resolver-rate 0 --no-auth -q"
# tests/memcheck.sh: one thread runs at a time under Valgrind and memory is shadowed,
# so bounds on timing races and on peak RSS are not checked there (the rest is)
UNDER_VG=${UNDER_VG:-0}

want="${*:-S1 S2 S3 S4 S5 S6 S7 S8 S9 S10 S11 S12 S13 S14 S15 S16 S17 S18 S19 S20 S21 S22 S23 S24 S25 S26 S27 S28 S29 S30 S31 S32 S33 S34 S35 S36 S37 S38 S39 S40 S41 S42 S43 S44 S45 S46 S47 S48 S49 S50 S51 S52 S53 S54 S55 S56 S57 S58 S59 S60 S61 S62 S63 S64 S65 S66 S67 S68 S69 S70}"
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
    # one pass, so nothing may be lost to the mock itself: uncapped, 8 threads outrun the
    # single-threaded mock and the kernel drops ~80k replies at its socket (UdpRcvbufErrors)
    D ptr 10.0.0.0/16 -r $R --resolver-rate 50000 --no-auth -q --passes 1 --retries 2 --timeout 200 --max-timeout 300 -o o.txt; rc=$?
    ok "$([ $rc = 2 ] && [ "$(uniq1 o.txt)" = "$w_names" ] && [ "$(nlines o.txt.lost)" = "$w_lost" ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w_names lost=$(nlines o.txt.lost)/$w_lost"; unmock;;
S4) echo "S4 resolver drops everything over 20000 q/s, one pass: the rate control must find the limit"; mock 15353 -H 3 -r 20000; clean
    D ptr 10.0.0.0/16 $FAST --passes 1 -o o.txt; rc=$?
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
    $WRAP "$BIN" ptr 10.0.0.0/16 $FAST --window 256 -o o.txt & P=$!; armed $P
    for i in $(seq 1 600); do [ -s o.txt.ckpt ] && break; sleep 0.05; done; sleep 0.5; kill -$sig $P; wait $P; rc1=$?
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
S12) echo "S12 record types, CNAME chain, TC=1 -> TCP, 300 records, empty replies, JSON"; mock 15353 -H 3; clean
    printf 'types.lab.test\ncname.lab.test\n' > n.txt
    D resolve -l n.txt -T MX,TXT,CAA,SRV,AAAA,SOA,A -r $R -q -o o.txt; rc=$?
    echo big.lab.test | D resolve -T TXT -r $R -q > big.txt
    echo many.lab.test | D resolve -T TXT -r $R -q > many.txt
    echo many.lab.test | D resolve -T TXT -r $R -q -j > many.json
    fl=0; for i in 1 2 3 4 5 6; do [ "$(echo flaky.lab.test | D resolve -T TXT -r $R -q | wc -l)" = 3 ] && fl=$((fl + 1)); done
    echo cname.lab.test | D resolve -j -r $R -q > j.json
    py "import json;d=json.loads(open('j.json').read());assert d['a']==['10.0.0.1'] and d['cname']==['target.lab.test']" 2>/dev/null; js=$?
    mj=$(py "import json;print(len(json.loads(open('many.json').read())['txt']))" 2>/dev/null)
    ok "$([ $rc = 0 ] && [ "$(nlines o.txt)" = 8 ] && [ "$(nlines big.txt)" = 12 ] && [ $js = 0 ] && \
          [ "$(nlines many.txt)" = 300 ] && [ "$mj" = 300 ] && [ $fl = 6 ] && echo 1)" \
       "rc=$rc records=$(nlines o.txt)/8, big TXT over TCP=$(nlines big.txt)/12, 300 records=$(nlines many.txt)/$mj, \
empty no-SOA replies retried=$fl/6, json ok=$([ $js = 0 ] && echo yes || echo no)"; unmock;;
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
    # each line must be refused (exit 1) before any query is sent
    bad=0; badl=""; n=0
    while IFS= read -r l; do
        [ -z "$l" ] && continue; n=$((n + 1))
        eval "set -- $l"; D "$@" -r 127.0.0.1:15399 > o.txt 2>/dev/null < /dev/null; r=$?
        if [ $r != 1 ] || [ -s o.txt ]; then bad=$((bad + 1)); badl="$badl [$l -> $r]"; fi
    done <<'EOF2'
ptr 10.0.0.0/30 --port 053x
ptr 10.0.0.0/30 --port ' 53'
ptr 10.0.0.0/30 --port +53
ptr 10.0.0.0/30 -t 17
ptr 10.0.0.0/30 --window 0
ptr 10.0.0.0/30 --rate 0.5
ptr 10.0.0.0/30 --resolver-rate inf
ptr 10.0.0.0/30 --resolver-rate 0x10
ptr 10.0.0.0/30 --rcvbuf 1
ptr 10.0.0.0/30 --timeout 100 --timeout 200
ptr 10.0.0.0/30 --timeout 5000 --max-timeout 100
ptr 10.0.0.0/30 --timeout 100 --min-timeout 200
ptr 10.0.0.0/30 -o ''
ptr 10.0.0.0/30 ''
ptr 10.0.0.0/30 --match '('
ptr 10.0.0.0/30 --seed 1 --no-shuffle
ptr 10.0.0.0/30 --no-auth --auth-port 5353
ptr 10.0.0.0/30 --no-lost --lost x.lost -o x
ptr 10.0.0.0/30 -q -v
ptr 10.0.0.0/30 -q --stats 5
ptr 10.0.0.0/30 --rcode NOERROR --all
ptr 10.0.0.0/30 --rcode NOERROR,noerror
ptr 10.0.0.0/30 --rcode ,
ptr 10.0.0.0/30 -j --names-only
resolve -T A,A
resolve -T A,,MX
resolve -T AXFR
resolve n1.txt n2.txt
resolve -l n1.txt n1.txt
brute -w w.txt -d lab.test,
brute -w w.txt -d lab.test stray
gen -f 'x%x.lab.test' -e 3 stray
gen -f 'x%x.lab.test' -s 5
gen -f 'x%x.lab.test' -s 1 -e +3
resolvers a b
cidr 10.0.0.0/30 --count --expand
cidr 10.0.0.0/30 --seed 5
cpu extra
version extra
help bogus
bench x
bench --end 5
resolvers 127.0.0.1:15399 --check ,
resolvers 127.0.0.1:15399 --check a,a
resolvers 127.0.0.1:15399 --check bad..name
resolvers 127.0.0.1:15399 --nx-zone x,y,z
asn AS1 --sources radbb
asn AS1 --sources ripe,ripe
asn AS1 --merge both
resolve -l n1.txt --resp-only --all
ptr 10.0.0.0/30 --names-only --rcode NXDOMAIN
resolve -l n1.txt --force
resolve -l n1.txt --pass-factor 0.5
resolve -l n1.txt --wildcard-probes 3
brute -w w.txt -d /nonexistent/zones.txt
resolve -l n1.txt -T TYPE+1
resolve -l n1.txt -T TYPE-18446744073709551615
resolve -l n1.txt -o --force
gen -f 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa%x.t' -e 2
gen -f '%2147483648x.lab.test' -e 2
EOF2
    ok "$([ $a = 1 ] && [ $b = 1 ] && [ $c = 1 ] && [ $d = 1 ] && [ $bad = 0 ] && echo 1)" \
       "inapplicable=$a unknown=$b bad pattern=$c resume without -o=$d; $((n - bad))/$n bad lines refused$badl";;
S21) echo "S21 messy input on stdin: CRLF, tabs, comments, junk, a 10000-byte line"; mock 15353 -H 3
    { printf 'h1.lab.test\r\n\n# comment\n\th2.lab.test  A\nbad\x01name\n'; head -c 10000 /dev/zero | tr '\0' a; printf '\nwww.lab.test\nh3.lab.test\nmail.lab.test MX\n'; } > in.txt
    D resolve -r $R --resolver-rate 0 -q < in.txt > o.txt 2> err.txt; rc=$?
    exp=$(for l in h1 h2 www h3; do py "
h=0xcbf29ce484222325
for c in b'$l.lab.test': h=((h^c)*0x100000001b3)&0xffffffffffffffff
print('$l' if h%3==0 else '')"; done | grep -c .)
    ok "$([ $rc = 0 ] && [ "$(grep -c ' A\|	A	' o.txt)" = "$exp" ] && grep -q "invalid name" err.txt && grep -q "longer than" err.txt && echo 1)" \
       "rc=$rc A lines=$(grep -c '	A	' o.txt)/$exp, invalid name and long line reported"; unmock;;
S22) echo "S22 cidr edge cases"
    a=$(D cidr 0.0.0.0/0 --count); b=$(D cidr 10.0.0.0/24 10.0.1.0/24); c=$(D cidr 10.0.0.0/24 -x 10.0.0.128/25)
    d=$(D cidr 10.0.0.0/30 --expand | wc -l); e=$(D cidr 10.0.0.0/24 --split 26 | wc -l); f=$(D cidr 255.255.255.255 --count)
    D ptr 10.0.0.0/24 -x 10.0.0.0/23 -r $R -q 2>/dev/null; g=$?
    ok "$([ "$a" = 4294967296 ] && [ "$b" = 10.0.0.0/23 ] && [ "$c" = 10.0.0.0/25 ] && [ $d = 4 ] && [ $e = 4 ] && [ "$f" = 1 ] && [ $g = 1 ] && echo 1)" \
       "/0=$a merge=$b subtract=$c expand=$d split=$e /32=$f empty-ptr rc=$g";;
S23) echo "S23 pattern across 2^32 (%08x grows to 9 digits)"; mock 15353 -H 1
    D gen -f 'v%08x.lab.test' -s 4294967294 -e 4294967298 -r $R --resolver-rate 0 --all --no-wildcard -q > o.txt; rc=$?
    ok "$([ $rc = 0 ] && grep -q '^vfffffffe.lab.test' o.txt && grep -q '^v100000001.lab.test' o.txt && [ "$(cut -f1 o.txt | sort -u | wc -l)" = 4 ] && echo 1)" \
       "rc=$rc names: $(cut -f1 o.txt | sort -u | tr '\n' ' ')"; unmock;;
S24) echo "S24 one dead resolver among two (dead one is avoided)"; mock 15353 -H 3; clean
    t0=$(date +%s%N); D ptr 10.0.0.0/18 -r $R,127.0.0.1:15398 --resolver-rate 0 --no-auth -q --timeout 300 --max-timeout 600 -o o.txt; rc=$?; t=$(( ($(date +%s%N) - t0) / 1000000 ))
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 5461 ] && [ $t -lt 20000 ] && echo 1)" "rc=$rc names=$(uniq1 o.txt)/5461 in ${t} ms"; unmock;;
S25) echo "S25 every JSON line parses (hostile PTR names, all record types)"; mock 15355 -H 1 -E; mock 15353 -H 3
    D ptr 10.0.0.64/28 -r 127.0.0.1:15355 --resolver-rate 0 --no-auth -q -j --all > j1.json; r1=$?
    printf 'types.lab.test\ncname.lab.test\nnx.lab.test\n' | D resolve -T A,MX,TXT,CAA,SRV,SOA,AAAA -r $R -q -j --all > j2.json; r2=$?
    py "
import json
n=0
for f in ('j1.json','j2.json'):
    for l in open(f):
        json.loads(l); n+=1
print(n)" > jn.txt 2>&1; jr=$?
    ok "$([ $r1 = 0 ] && [ $r2 = 0 ] && [ $jr = 0 ] && [ "$(cat jn.txt)" -ge 30 ] && echo 1)" "rc=$r1/$r2, valid JSON lines: $(cat jn.txt)"; unmock;;
S26) echo "S26 --names-only, and a closed pipe (| head) exits 141 quietly"; mock 15353 -H 3
    D ptr 10.0.0.0/16 $FAST 2> pipe.err | head -1 > /dev/null; rc=${PIPESTATUS[0]}
    D gen -f 'h%04x.lab.test' -e 300 -r $R --resolver-rate 0 -q --names-only > no.txt; r2=$?
    ok "$([ $rc = 141 ] && [ ! -s pipe.err ] && [ $r2 = 0 ] && ! grep -q '	' no.txt && [ "$(nlines no.txt)" -gt 50 ] && echo 1)" \
       "pipe rc=$rc stderr bytes=$(wc -c < pipe.err), names-only lines=$(nlines no.txt), no columns"; unmock;;
S27) echo "S27 the .lost file is valid input for a later run"; mock 15353 -H 3 -x 7; clean
    D ptr 10.0.0.0/20 $FAST --passes 1 --retries 1 --timeout 150 --max-timeout 200 -o o.txt; r1=$?; nl=$(nlines o.txt.lost)
    cp o.txt.lost again.txt; rm -f o2.txt*
    D ptr -i again.txt $FAST --passes 1 --retries 1 --timeout 150 --max-timeout 200 -o o2.txt; r2=$?
    ok "$([ $r1 = 2 ] && [ $r2 = 2 ] && [ "$nl" -gt 500 ] && [ "$(nlines o2.txt.lost)" = "$nl" ] && echo 1)" \
       "first rc=$r1 lost=$nl, re-run rc=$r2 lost=$(nlines o2.txt.lost)"; rm -f o2.txt*; unmock;;
S28) echo "S28 4 workers x window 16384 on /16"; mock 15353 -H 3; clean
    D ptr 10.0.0.0/16 $FAST -t 4 --window 16384 -o o.txt; rc=$?
    dup=$(cut -f1 o.txt | sort | uniq -d | wc -l)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && [ $dup = 0 ] && echo 1)" "rc=$rc names=$(uniq1 o.txt)/21845 duplicates=$dup"; unmock;;
S29) echo "S29 SIGINT during NS discovery, then --resume"; mock 15353 -H 3 -D 400; mock 15354 -H 3 -A; clean
    $WRAP "$BIN" ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -q -o o.txt & P=$!; armed $P; sleep 0.6; kill -INT $P; wait $P; r1=$?
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -q -o o.txt --resume; r2=$?
    w=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0))")
    ok "$([ $r1 = 130 ] && [ $r2 = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && echo 1)" "interrupted rc=$r1, resumed rc=$r2, names=$(uniq1 o.txt)/$w"; unmock;;
S30) echo "S30 --rcode filter and --no-recurse"; mock 15353 -H 3 -S 11; mock 15354 -H 3 -A
    wsf=$(count 20 "ip%11==1"); wnx=$(count 20 "ip%3!=0 and ip%11!=1")
    D ptr 10.0.0.0/20 $FAST --passes 1 --retries 1 --timeout 150 --rcode SERVFAIL > sf.txt; r1=$?
    D ptr 10.0.0.0/20 $FAST --passes 1 --rcode NXDOMAIN > nx.txt; r2=$?
    D ptr 10.0.0.0/22 -r 127.0.0.1:15354 --resolver-rate 0 --no-auth -q --no-recurse > nr.txt; r3=$?
    D ptr 10.0.0.0/22 -r 127.0.0.1:15354 --resolver-rate 0 --no-auth -q --passes 1 --retries 1 --timeout 150 > rd.txt; r4=$?
    ok "$([ "$(grep -c '	SERVFAIL$' sf.txt)" = "$wsf" ] && [ "$(grep -c '	NXDOMAIN$' nx.txt)" = "$wnx" ] && [ "$(nlines nr.txt)" = "$(count 22 'ip%3==0')" ] && [ "$(nlines rd.txt)" = 0 ] && [ $r4 = 2 ] && echo 1)" \
       "SERVFAIL lines=$(grep -c '	SERVFAIL$' sf.txt)/$wsf (rc $r1), NXDOMAIN lines=$(grep -c '	NXDOMAIN$' nx.txt)/$wnx (rc $r2), RD=0 names=$(nlines nr.txt) (rc $r3), RD=1 refused: rc $r4"; unmock;;
S31) echo "S31 resolver that never puts SOA into NODATA: TCP re-asks stop after 32 (plus what is in flight)"; mock 15353 -H 1 -Z; clean
    awk 'BEGIN{for(i=0;i<3000;i++) printf "h%05d.lab.test\n", i}' > n.txt
    t0=$(date +%s%N); D resolve -l n.txt -T AAAA -r $R --all -o o.txt 2>err.txt; rc=$?; ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    nd=$(grep -c '	NODATA$' o.txt); tcp=$(grep -o '[0-9]* via TCP' err.txt | tail -1)
    # re-asks queued before the guard trips still go out: up to ~550 with 8 threads (testserver)
    ok "$([ $rc = 0 ] && [ "$nd" = 3000 ] && grep -q 'not re-asking' err.txt && { [ $UNDER_VG = 1 ] || { [ "${tcp%% *}" -lt 1000 ] && [ $ms -lt 5000 ]; }; } && echo 1)" \
       "rc=$rc NODATA=$nd/3000, $tcp, ${ms} ms, guard message: $(grep -c 'not re-asking' err.txt)"; unmock;;
S32) echo "S32 SIGINT while stdin stays open (FIFO with a live writer): exit 130 at once"; mock 15353 -H 3
    rm -f in.fifo; mkfifo in.fifo; exec 7<>in.fifo; printf 'h1.lab.test\nwww.lab.test\n' >&7
    t0=$(date +%s%N); $WRAP "$BIN" resolve -r $R --resolver-rate 0 -q < in.fifo > o.txt 2>/dev/null & P=$!
    armed $P; sleep 1; kill -INT $P; for i in $(seq 1 50); do kill -0 $P 2>/dev/null || break; sleep 0.1; done
    if kill -0 $P 2>/dev/null; then rc=hung; kill -KILL $P; wait $P 2>/dev/null; else wait $P; rc=$?; fi
    t=$(( ($(date +%s%N) - t0) / 1000000 )); exec 7>&-; rm -f in.fifo
    ok "$([ "$rc" = 130 ] && [ $t -lt 4000 ] && echo 1)" "rc=$rc after ${t} ms"; unmock;;
S33) echo "S33 hard stop while TCP answers are pending: no false losses, resume completes"; mock 15353 -H 3 -T 1500; clean
    for i in $(seq 1 20); do echo "big.lab.test TXT"; done > n.txt
    $WRAP "$BIN" resolve -l n.txt -r $R --resolver-rate 0 -q --passes 1 -o o.txt & P=$!
    armed $P; sleep 2.2; kill -INT $P; sleep 0.3; kill -INT $P; wait $P; r1=$?; l1=$(nlines o.txt.lost)
    unmock; mock 15353 -H 3	# the -T mock still sleeps on the dead run's connections
    D resolve -l n.txt -r $R --resolver-rate 0 -q --passes 1 -o o.txt --resume; r2=$?
    ok "$([ $r1 = 130 ] && [ "$l1" = 0 ] && [ $r2 = 0 ] && [ ! -e o.txt.lost ] && [ "$(nlines o.txt)" -ge 240 ] && echo 1)" \
       "interrupted rc=$r1 lost lines=$l1/0, resume rc=$r2 lines=$(nlines o.txt)/>=240, .lost $([ -e o.txt.lost ] && echo exists || echo absent)"; unmock;;
S34) echo "S34 file size limit mid-write (short write, then EFBIG), then --resume: no glued lines"; mock 15353 -H 3; clean
    ( trap '' XFSZ; ulimit -f 200; exec $WRAP "$BIN" ptr 10.0.0.0/16 $FAST --passes 1 --rate 5000 -o o.txt 2> err.txt ); r1=$?
    D ptr 10.0.0.0/16 $FAST --passes 1 -o o.txt --resume 2>>err.txt; r2=$?
    bad=$(grep -cvE '^10\.0\.[0-9]+\.[0-9]+	host-10-0-[0-9]+-[0-9]+\.example\.net$' o.txt)
    ok "$([ $r1 = 1 ] && grep -q "too large" err.txt && [ $r2 = 0 ] && [ "$bad" = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && echo 1)" \
       "limited rc=$r1, resume rc=$r2, malformed lines=$bad, names=$(uniq1 o.txt)/21845"; unmock;;
S35) w=$(count 22 "ip%5==2")
    echo "S35 pass 2 re-asks only never-answered names for > 10 s: rc 2 with a .lost, not a dead-resolver abort"; mock 15353 -H 3 -x 5; clean
    D ptr 10.0.0.0/22 $FAST --passes 2 --retries 3 --timeout 3000 --min-timeout 3000 --max-timeout 3000 -o o.txt 2> err.txt; rc=$?
    ok "$([ $rc = 2 ] && ! grep -q "no server answered" err.txt && [ "$(nlines o.txt.lost)" = "$w" ] && echo 1)" \
       "rc=$rc lost=$(nlines o.txt.lost)/$w abort message: $(grep -c "no server answered" err.txt)"; unmock;;
S36) echo "S36 output file deleted while interrupted: --resume refuses instead of losing results"; mock 15353 -H 3; clean
    $WRAP "$BIN" ptr 10.0.0.0/16 $FAST --passes 1 --rate 4000 -o o.txt & P=$!; armed $P; sleep 3; kill -INT $P; wait $P; r1=$?
    rm -f o.txt; D ptr 10.0.0.0/16 $FAST --passes 1 -o o.txt --resume 2> err.txt; r2=$?
    ok "$([ $r1 = 130 ] && [ $r2 = 1 ] && grep -q "is gone" err.txt && echo 1)" "interrupted rc=$r1, resume without the output rc=$r2"; unmock;;
S37) echo "S37 the rate controller starts every run from zero (no wrapped deltas in pass 2)"; mock 15353 -H 3 -l 20; clean
    D ptr 10.0.0.0/18 -r $R --no-auth --passes 2 --retries 1 --timeout 1000 --min-timeout 1000 -v -o o.txt 2> err.txt; rc=$?
    bogus=$(grep -cE 'rate .*sent [0-9]{10,}/s' err.txt); steps=$(grep -c 'rate .*loss' err.txt)
    ok "$([ $rc -le 2 ] && [ "$bogus" = 0 ] && echo 1)" "rc=$rc rate steps=$steps, with absurd rates=$bogus"; unmock;;
S38) echo "S38 --no-lost --passes 2: interrupted in pass 2, --resume finishes"; mock 15353 -H 3 -x 5 -D 300; clean
    $WRAP "$BIN" ptr 10.0.0.0/20 $FAST --no-lost --passes 2 --retries 1 --timeout 1000 --min-timeout 1000 -o o.txt 2> err.txt & P=$!
    armed $P; for i in $(seq 1 150); do grep -q "^pass 2" o.txt.ckpt 2>/dev/null && break; sleep 0.1; done; sleep 0.5; kill -INT $P; wait $P; r1=$?
    p=$(sed -n 's/^pass //p' o.txt.ckpt)
    D ptr 10.0.0.0/20 $FAST --no-lost --passes 2 --retries 1 --timeout 1000 --min-timeout 1000 -o o.txt --resume 2>> err.txt; r2=$?
    w=$(count 20 "ip%3==0 and ip%5!=2")
    ok "$([ $r1 = 130 ] && [ "$p" = 2 ] && [ $r2 = 2 ] && [ "$(uniq1 o.txt)" = "$w" ] && ! ls o.txt.lost* >/dev/null 2>&1 && echo 1)" \
       "interrupted in pass $p rc=$r1, resume rc=$r2 names=$(uniq1 o.txt)/$w"; unmock;;
S39) echo "S39 every answer needs TCP: the TCP queue is bounded (peak RSS vs. a UDP-only run)"; mock 15353 -H 3; clean
    # ASan's quarantine would keep every freed TCP job: keep it small here
    peak() { ASAN_OPTIONS="${ASAN_OPTIONS:-}:quarantine_size_mb=1" $WRAP "$BIN" resolve -l $1 -r $R --resolver-rate 0 -q -t 1 --tcp-threads 1 --window 1024 --names-only > /dev/null & local p=$! h=0 v
             while kill -0 $p 2>/dev/null; do v=$(awk '/VmHWM/{print $2}' /proc/$p/status 2>/dev/null); [ -n "$v" ] && h=$v; sleep 0.1; done
             wait $p; echo "$? $h"; }
    awk 'BEGIN{for(i=0;i<60000;i++) print "big.lab.test TXT"}' > n.txt; awk 'BEGIN{for(i=0;i<60000;i++) print "h1.lab.test A"}' > n2.txt
    read r1 h1 < <(peak n2.txt); read r2 h2 < <(peak n.txt); d=$((h2 - h1))
    ok "$([ $r1 = 0 ] && [ $r2 = 0 ] && { [ $UNDER_VG = 1 ] || [ $d -lt 12000 ]; } && echo 1)" "rc=$r1/$r2 peak RSS UDP-only ${h1} kB, all-TCP ${h2} kB, difference ${d} kB (< 12000)"; unmock;;
S40) echo "S40 asn against fake RIPEstat/IRRd/whois servers (truncation, chunking, TLS host check)"
    python3 -I "$HERE/fakeasn.py" "$W" 15740 > fake.log 2>&1 & pids+=($!)
    for i in $(seq 300); do grep -q ready fake.log && break; sleep 0.1; done   # certificates take a while under load
    A() { local m=$1; shift; ASAN_OPTIONS="${ASAN_OPTIONS:-}:verify_asan_link_order=0" LD_PRELOAD=$FI SSL_CERT_FILE=$W/ca.pem \
          FAKE_HOSTS="stat.ripe.net=$m,whois.radb.net=15742,rr.ntt.net=15742,whois.ripe.net=15743" D asn --net-timeout 3000 "$@" 2>>asn.err; }
    res=""; good=1
    for c in "ripestat 1 0 40" "ripestat 2 2 0" "ripestat 3 0 40" "ripestat 4 2 0" "ripestat 5 0 40" "ripestat 6 2 0" \
             "radb 1 0 40" "radb 2 2 0" "ntt 3 2 0" "ripe 1 0 40" "ripe 2 2 0"; do
        set -- $c; out=$(A 15740 AS$2 --sources $1); rc=$?; n=$(printf '%s' "$out" | grep -c .)
        wide=$(printf '%s\n' "$out" | grep -vc '^10\.[0-9]*\.0\.0/16$')
        [ $rc = $3 ] && [ $n = $4 ] && { [ $n = 0 ] || [ $wide = 0 ]; } || good=0; res="$res $1/AS$2:rc$rc,$n"
    done
    out=$(A 15741 AS1 --sources ripestat); rc=$?
    ok "$([ $good = 1 ] && [ $rc = 2 ] && [ -z "$out" ] && grep -q 'certificate verification failed' asn.err && echo 1)" \
       "$res; wrong host name rc=$rc"; unmock;;
S41) echo "S41 RFC breakers (mockdns -M): bad records skipped, bogus replies dropped, BADVERS/FORMERR fallback, .onion/.localhost never sent"
    mock 15358 -M; clean
    printf '%s\n' ttl.bad.test poison.bad.test class.bad.test chain.bad.test dup.bad.test loop.bad.test badvers.bad.test \
        'any.bad.test ANY' 'tcpedns.bad.test TXT' nxsoa.bad.test opt2.bad.test optan.bad.test alen.bad.test opcode.bad.test \
        qr.bad.test fwd.bad.test hdrptr.bad.test long.bad.test cnjunk.bad.test secret.onion x.localhost > n.txt
    D resolve -l n.txt -r 127.0.0.1:15358 --resolver-rate 0 --all --passes 1 --retries 1 --timeout 150 --max-timeout 300 -q -o o.txt 2> err.txt; rc=$?
    echo ttl.bad.test | D resolve -r 127.0.0.1:15358 --resolver-rate 0 -q -j > t.json
    printf '%s\t%s\t%s\n' ttl.bad.test A 10.0.0.1 poison.bad.test A 10.0.0.2 class.bad.test A 10.0.0.4 \
        chain.bad.test CNAME c1.bad.test c1.bad.test CNAME c2.bad.test c2.bad.test A 10.0.0.6 dup.bad.test A 10.0.0.5 \
        badvers.bad.test A 10.0.0.3 any.bad.test HINFO '"RFC8482" ""' tcpedns.bad.test TXT '"ok"' > want.txt
    printf '%s\t%s\n' nxsoa.bad.test NXDOMAIN >> want.txt
    sort want.txt > want.s; sort o.txt > got.s 2>/dev/null
    printf '%s\n' opt2 optan alen opcode qr fwd hdrptr long cnjunk loop | sed 's/$/.bad.test/' | sort > wlost.s
    cut -f1 o.txt.lost 2>/dev/null | sort > glost.s
    py "import json;d=json.loads(open('t.json').read());assert d['ttl']==0 and d['a']==['10.0.0.1']" 2>/dev/null; js=$?
    ok "$([ $rc = 2 ] && cmp -s want.s got.s && cmp -s wlost.s glost.s && [ $js = 0 ] && grep -q 'not sent' err.txt && \
          ! grep -qE 'onion|localhost|6\.6\.6\.6|victim' o.txt o.txt.lost && echo 1)" \
       "rc=$rc lines=$(nlines o.txt)/$(nlines want.txt) same=$(cmp -s want.s got.s && echo yes || echo no), \
lost=$(nlines o.txt.lost)/10 same=$(cmp -s wlost.s glost.s && echo yes || echo no), TTL top bit -> 0: $([ $js = 0 ] && echo yes || echo no), \
special names reported: $(grep -c 'not sent' err.txt)"
    [ -n "${VERBOSE:-}" ] && { diff want.s got.s; diff wlost.s glost.s; }; unmock;;
S42) echo "S42 an output that is an input or another output is refused; Ctrl-C ends FIFO readers"; clean
    printf 'h1.lab.test\nh2.lab.test\n' > n.txt; ln -f n.txt hard.txt; ln -sf n.txt sym.txt; echo 10.0.0.0/30 > r.txt
    bad=0; badl=""; k=0
    while IFS= read -r l; do
        [ -z "$l" ] && continue; k=$((k + 1)); eval "set -- $l"
        D "$@" -q > /dev/null 2> e.txt < /dev/null; r=$?
        { [ $r = 1 ] && grep -q 'same file\|stdout\|file name' e.txt; } || { bad=$((bad + 1)); badl="$badl [$l -> $r]"; }
    done <<'EOF2'
resolve -l n.txt -o n.txt --force -r 127.0.0.1:15399
resolve -l n.txt -o hard.txt --force -r 127.0.0.1:15399
resolve -l n.txt -o sym.txt --force -r 127.0.0.1:15399
resolve -l n.txt -o ./x.txt --lost x.txt -r 127.0.0.1:15399
resolve -l n.txt -o y.txt --lost n.txt -r 127.0.0.1:15399
resolve -l z.txt.lost -o z.txt -r 127.0.0.1:15399
resolve -l n.txt --lost - -r 127.0.0.1:15399
brute -w n.txt -d lab.test -o n.txt --force -r 127.0.0.1:15399
cidr r.txt -o r.txt
cidr -i hard.txt -o n.txt
resolvers 127.0.0.1:15399 --baseline 127.0.0.1:15399 -o s.txt --report s.txt
resolvers 127.0.0.1:15399 --baseline 127.0.0.1:15399 --report -
EOF2
    touch z.txt.lost; intact=$(nlines n.txt)
    mkfifo in.fifo; exec 7<>in.fifo; printf '10.0.0.0/30\n' >&7; hung=""
    for c in "cidr" "cidr -i in.fifo" "wildcard -l in.fifo -r 127.0.0.1:15399"; do
        if [ "$c" = cidr ]; then $WRAP "$BIN" cidr < in.fifo > /dev/null 2>&1 & else $WRAP "$BIN" $c > /dev/null 2>&1 & fi; P=$!
        armed $P; sleep 0.5; kill -INT $P; for i in $(seq 1 30); do kill -0 $P 2>/dev/null || break; sleep 0.1; done
        if kill -0 $P 2>/dev/null; then hung="$hung [$c]"; kill -KILL $P; wait $P 2>/dev/null; else wait $P; [ $? = 130 ] || hung="$hung [$c rc]"; fi
    done; exec 7>&-; rm -f in.fifo
    ok "$([ $bad = 0 ] && [ "$intact" = 2 ] && [ -z "$hung" ] && echo 1)" \
       "$((k - bad))/$k collisions refused$badl, input intact=$intact/2, FIFO readers stopped by Ctrl-C${hung:+, hung:$hung}";;
S43) w=$(py "print(sum(1 for ip in range(167837696,167837696+1024) if ip%3==0))")
    ns=$(py "print(sum(1 for ip in range(167837696,167837696+1024) if ip%5==4))")
    echo "S43 authoritative server slips (empty TC=1) on ip%5==4 every time: those go over pipelined TCP, few connections, no fallback"
    mock 15353 -H 3; mock 15354 -H 3 -A -C 5; clean
    D ptr 10.1.0.0/22 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -t 4 --timeout 200 --max-timeout 400 -o o.txt 2>err.txt; rc=$?
    unmock; atcp=$(grep -o 'tcp [0-9]*$' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    conns=$(grep -o 'tcpconn [0-9]*' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    fb=$(grep -o '[0-9]* fallback' err.txt | tail -1 | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${atcp:-0}" -ge "$ns" ] && [ "${conns:-99}" -le 8 ] && [ "${fb:-x}" = 0 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, TCP queries=${atcp:-?} (>= $ns slipping names), connections=${conns:-?} (<= 8), fallback=${fb:-?} (want 0)";;
S44) w=$(py "print(sum(1 for ip in range(167837696,167837696+1024) if ip%3==0))")
    echo "S44 authoritative server slips once per name: the TCP attempt answers at once, no UDP retry, no fallback"
    mock 15353 -H 3; mock 15354 -H 3 -A -K 5; clean
    D ptr 10.1.0.0/22 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -o o.txt 2>err.txt; rc=$?
    unmock; atcp=$(grep -o 'tcp [0-9]*$' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    fb=$(grep -o '[0-9]* fallback' err.txt | tail -1 | cut -d' ' -f1); slip=$(grep -o '[0-9]* slip' err.txt | tail -1 | cut -d' ' -f1)
    rt=$(grep 'pass 1/3:' err.txt | grep -o '[0-9]* retries' | tail -1 | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${atcp:-0}" -gt 0 ] && [ "${fb:-x}" = 0 ] && [ "${rt:-x}" = 0 ] && [ "${slip:-0}" -gt 0 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, TCP=${atcp:-?} (> 0), fallback=${fb:-?} and retries=${rt:-?} (want 0), slips=${slip:-?}";;
S45) w=$(py "print(sum(1 for ip in range(167837696,167837696+8192) if ip%3==0))")
    echo "S45 authoritative server with RRL: 3000 answers/s over UDP, over that every 2nd query slips: the whole server moves to TCP"
    mock 15353 -H 3; mock 15354 -H 3 -A -r 3000 -s; clean
    t0=$(date +%s%N); D ptr 10.1.0.0/19 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -t 4 -o o.txt 2>err.txt; rc=$?; t=$(( ($(date +%s%N) - t0) / 1000000 ))
    unmock; atcp=$(grep -o 'tcp [0-9]*$' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    conns=$(grep -o 'tcpconn [0-9]*' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${atcp:-0}" -gt 1000 ] && [ "${conns:-99}" -le 8 ] && grep -q 'asking it over TCP' err.txt && [ $t -lt 15000 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, TCP queries=${atcp:-?} (> 1000), connections=${conns:-?} (<= 8), moved to TCP: $(grep -c 'asking it over TCP' err.txt), ${t} ms";;
S46) # 10.1.0.0/20: /24s with third octet % 4 == 3 do not exist (NS NXDOMAIN), 1024 addresses
    nxpy="m=lambda x:(x^(x>>16))&0xffffffff
def f(x):
    x^=x>>16; x=(x*0x85ebca6b)&0xffffffff; x^=x>>13; x=(x*0xc2b2ae35)&0xffffffff; return x^(x>>16)
r=range(167837696,167837696+4096)
nx=[ip for ip in r if (ip>>8&255)%4==3]"
    w=$(py "$nxpy
print(sum(1 for ip in r if ip%3==0 and (ip>>8&255)%4!=3))")
    wa=$(py "$nxpy
print(sum(1 for ip in nx if f(ip)%8==0))")
    echo "S46 NXDOMAIN /24s are not asked (RFC 8020), 1 in 8 audited and confirmed"
    mock 15353 -H 3 -X 4; mock 15354 -H 3 -A -X 4; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --nx-audit 8 -o o.txt 2>err.txt; rc=$?
    unmock; line=$(grep 'addresses not asked' err.txt | head -1)
    cut=$(echo "$line" | grep -o '[0-9]* addresses not asked' | cut -d' ' -f1)
    aud=$(echo "$line" | grep -o '[0-9]* asked as a check' | cut -d' ' -f1)
    bad=$(echo "$line" | grep -o '[0-9]* checks failed' | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${aud:-x}" = "$wa" ] && [ "${cut:-x}" = $((1024 - wa)) ] && [ "${bad:-x}" = 0 ] && grep -q '4 /24 NXDOMAIN' err.txt && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, not asked=${cut:-?}/$((1024 - wa)), audited=${aud:-?}/$wa, failed checks=${bad:-?}";;
S47) w=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0))")
    wb=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0 and (ip>>8&255)%4==3))")
    echo "S47 a server that says NXDOMAIN for /24s that hold names: the audit reports it, --no-nx-cut gets every name"
    mock 15353 -H 3 -X 4 -Y; mock 15354 -H 3 -A -X 4 -Y; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --nx-audit 1 -o o.txt 2>err.txt; rc1=$?
    n1=$(uniq1 o.txt); bad=$(grep -o '[0-9]* checks failed' err.txt | head -1 | cut -d' ' -f1)
    warned=$(grep -c 'nx-cut audit:' err.txt); clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --no-nx-cut -o o.txt 2>err2.txt; rc2=$?
    n2=$(uniq1 o.txt); unmock
    # each NX /24 fails at least one check; once one finds a PTR, the cut is lifted and the
    # rest of the /24 is asked as usual, so how many checks fail depends on timing
    wn=$([ "${bad:-0}" -lt 10 ] && echo "${bad:-0}" || echo 10)
    ok "$([ $rc1 = 0 ] && [ "$n1" = "$w" ] && [ "${bad:-0}" -ge 4 ] && [ "${bad:-0}" -le "$wb" ] && [ "$warned" = "$wn" ] && [ $rc2 = 0 ] && [ "$n2" = "$w" ] && ! grep -q 'not asked' err2.txt && echo 1)" \
       "audit every address: rc=$rc1 names=$n1/$w failed checks=${bad:-?} (4..$wb) warnings=$warned/$wn; --no-nx-cut: rc=$rc2 names=$n2/$w";;
S48) wl=$(count 22 "ip%5==2")
    echo "S48 --stats-file: valid JSON snapshots, names the stuck task that holds the checkpoint (and -v logs it)"
    mock 15353 -H 3 -x 5; clean; rm -f st.json mid.json
    $WRAP "$BIN" ptr 10.0.0.0/22 -r $R --resolver-rate 0 --no-auth --stats 1 --passes 1 --timeout 2000 --min-timeout 2000 \
        --max-timeout 4000 --retries 3 --stats-file st.json -o o.txt -v 2>err.txt & P=$!
    sleep 9; cp st.json mid.json 2>/dev/null; wait $P; rc=$?; unmock
    res=$(py "
import json
try:
    m = json.load(open('mid.json')); f = json.load(open('st.json'))
except Exception as x:
    print('bad-json', x); raise SystemExit
h = m['holder'] or ''
ok = (not m['final'] and h.startswith('unit ') and '(10.0.' in h and 'in worker' in h and m['units']['stall_s'] >= 5
      and f['final'] and f['units']['done'] == 1024 and f['totals']['lost'] == $wl and f['holder'] is None
      and f['top_servers'][0]['server'] == '$R' and m['top_sets'][0]['set'] == 0)
print('ok' if ok else 'mismatch', repr(h)[:90])")
    ok "$([ $rc = 2 ] && [ "${res%% *}" = ok ] && grep -q 'checkpoint held .* by unit .* in worker' err.txt && echo 1)" \
       "rc=$rc snapshot check: $res; -v holder lines: $(grep -c 'checkpoint held' err.txt)";;
S49) # 10.1.0.0/20: /24s with third octet % 4 == 2 are lame (SERVFAIL to NS and PTR), 1024 addresses
    lpy="def f(x):
    x^=x>>16; x=(x*0x85ebca6b)&0xffffffff; x^=x>>13; x=(x*0xc2b2ae35)&0xffffffff; return x^(x>>16)
r=range(167837696,167837696+4096)
lame=[ip for ip in r if (ip>>8&255)%4==2]"
    w=$(py "$lpy
print(sum(1 for ip in r if ip%3==0 and (ip>>8&255)%4!=2))")
    wa=$(py "$lpy
print(sum(1 for ip in lame if f(ip^0x5bd1e995)%8==0))")
    echo "S49 lame /24s (NS and the PTR probe fail): lost as \"lame\" without a query, 1 in 8 audited and confirmed"
    mock 15353 -H 3 -L 4; mock 15354 -H 3 -A -L 4; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --lame-audit 8 --passes 1 -o o.txt 2>err.txt; rc=$?
    unmock; line=$(grep 'lost as "lame"' err.txt | head -1)
    cut=$(echo "$line" | grep -o '[0-9]* addresses lost' | cut -d' ' -f1)
    aud=$(echo "$line" | grep -o '[0-9]* asked as a check' | cut -d' ' -f1)
    bad=$(echo "$line" | grep -o '[0-9]* checks failed' | cut -d' ' -f1)
    nl=$(grep -c '	lame$' o.txt.lost 2>/dev/null)
    ok "$([ $rc = 2 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${cut:-x}" = $((1024 - wa)) ] && [ "${aud:-x}" = "$wa" ] && [ "${bad:-x}" = 0 ] && [ "$nl" = $((1024 - wa)) ] && [ "$(nlines o.txt.lost)" = 1024 ] && grep -q '4 /24 lame' err.txt && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, lame cut=${cut:-?}/$((1024 - wa)) (lines $nl), audited=${aud:-?}/$wa, failed checks=${bad:-?}, lost lines=$(nlines o.txt.lost)/1024";;
S50) w=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0))")
    echo "S50 the NS query of some /24s fails but their PTRs work: the probe keeps them, every name arrives"
    mock 15353 -H 3 -L 4 -J; mock 15354 -H 3 -A -L 4 -J; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --passes 1 -o o.txt 2>err.txt; rc=$?; unmock
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && grep -q '0 /24 lame' err.txt && ! grep -q 'lost as "lame"' err.txt && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, $(grep -o '[0-9]* /24 lame' err.txt)";;
S51) w=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0))")
    echo "S51 lame /24s whose servers come back after 8 queries: --lame-audit 1 asks them all and reports the wrong verdict"
    mock 15353 -H 3 -L 4 -Q 8; mock 15354 -H 3 -A -L 4 -Q 8; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --lame-audit 1 --passes 1 -o o.txt 2>err.txt; rc=$?; unmock
    bad=$(grep -o '[0-9]* checks failed' err.txt | tail -1 | cut -d' ' -f1); warned=$(grep -c 'lame-cut audit:' err.txt)
    # the first answered check of a /24 lifts its cut (S56), so 4..1024 checks fail, by timing
    wn=$([ "${bad:-0}" -lt 10 ] && echo "${bad:-0}" || echo 10)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && grep -q '4 /24 lame' err.txt && [ "${bad:-0}" -ge 4 ] && [ "${bad:-0}" -le 1024 ] && [ "$warned" = "$wn" ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, $(grep -o '[0-9]* /24 lame' err.txt), failed checks=${bad:-?} (4..1024), warnings=$warned/$wn";;
S52) echo "S52 --events: the whole life of sampled tasks (TC=1 -> TCP; with --no-tcp-pipeline slips, retries, fallback); --events-sample picks a stable share"
    mock 15353 -H 3; mock 15354 -H 3 -A -C 5; clean; rm -f ev.txt ev0.txt ev4.txt
    D ptr 10.1.0.0/22 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --timeout 200 --max-timeout 400 --passes 1 \
      --events ev.txt --events-sample 1 -q -o o.txt; rc1=$?; clean
    D ptr 10.1.0.0/22 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --timeout 200 --max-timeout 400 --passes 1 \
      --no-tcp-pipeline --events ev0.txt --events-sample 1 -q -o o.txt; rc0=$?; clean
    D ptr 10.1.0.0/22 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --timeout 200 --max-timeout 400 --passes 1 \
      --events ev4.txt --events-sample 4 -q -o o.txt; rc2=$?; unmock
    res=$(py "
import collections
def load(path):
    ev = collections.defaultdict(list)
    for l in open(path):
        if l.startswith('#'): continue
        f = l.rstrip('\n').split('\t')
        if f[1] == 'pass 1/1': ev[f[4]].append(f[5])
    return ev
ev, ev0 = load('ev.txt'), load('ev0.txt')
# pipelined TCP: a TC=1 reply sends the next attempt over TCP (or the server is
# already asked over TCP); the answer comes over TCP, nothing falls back
slip = ev['10.1.0.3']; plain = ev['10.1.0.4']
rep = [e for e in slip if e.startswith('reply')]
tcp_ok = (slip[0].startswith('taken') and slip[-1].startswith('done: rcode 3')
          and not any(e.startswith('fallback') for e in slip)
          and rep and 'over TCP' in rep[-1]
          and (len(rep) == 1 or (len(rep) == 2 and ' TC' in rep[0] and 'next attempt goes over TCP' in ' '.join(slip))))
plain_ok = [e.split()[0] for e in plain] == ['taken:', 'send', 'reply', 'done:']
# without it: 7 slips over UDP, 6 retries, then the resolver
s0 = ev0['10.1.0.3']
old_ok = (sum(e.startswith('reply') and ' TC' in e for e in s0) == 7 and s0.count('retry (tc)') == 6
          and any(e.startswith('fallback') for e in s0) and s0[-1].startswith('done: rcode 3'))
u4 = set(l.split('\t')[3] for l in open('ev4.txt') if not l.startswith('#') and l.split('\t')[1] == 'pass 1/1')
ok = len(ev) == 1024 and len(ev0) == 1024 and tcp_ok and plain_ok and old_ok and 150 < len(u4) < 360
print('ok' if ok else 'mismatch', len(ev), len(ev0), tcp_ok, plain_ok, old_ok, len(u4))")
    ok "$([ $rc1 = 0 ] && [ $rc0 = 0 ] && [ $rc2 = 0 ] && [ "${res%% *}" = ok ] && echo 1)" \
       "rc=$rc1/$rc0/$rc2, check: $res (names logged twice, TCP life, plain life, UDP-slip life, units in a 1-in-4 sample)";;
S53) echo "S53 one SIGINT while 400 names wait in the TCP queue of a server whose TCP is dead: exit within seconds, no false losses, --resume completes"
    mock 15353 -H 3 -U; clean
    for i in $(seq 1 400); do echo "big.lab.test TXT"; done > n.txt
    $WRAP "$BIN" resolve -l n.txt -r $R --resolver-rate 0 -q --passes 1 -o o.txt & P=$!
    sleep 2; t0=$(date +%s%N); kill -INT $P
    for i in $(seq 1 600); do kill -0 $P 2>/dev/null || break; sleep 0.1; done
    t=$(( ($(date +%s%N) - t0) / 1000000 )); kill -0 $P 2>/dev/null && { kill -9 $P; t=never; }
    wait $P; r1=$?; l1=$(nlines o.txt.lost)
    unmock; mock 15353 -H 3	# TCP works again
    D resolve -l n.txt -r $R --resolver-rate 0 -q --passes 1 -o o.txt --resume; r2=$?
    ok "$([ $r1 = 130 ] && [ "$t" != never ] && [ "$t" -lt 9000 ] && [ "$l1" = 0 ] && [ $r2 = 0 ] && [ ! -e o.txt.lost ] && [ "$(nlines o.txt)" -ge 4800 ] && echo 1)" \
       "soft stop took ${t} ms (< 9000), rc=$r1, lost lines=$l1/0; resume rc=$r2 lines=$(nlines o.txt)/>=4800"; unmock;;
S54) wf=$(py "print(sum(1 for ip in range(167903232,167903232+65536) if ip%3==0))")
    echo "S54 a slow authoritative server (100 answers/s) must not hold back the tasks of a fast one, nor eat the --rate budget"
    mock 15353 -H 3 -2; mock 15354 -H 3 -A; mock 15354 -H 3 -A -b 127.0.0.2 -r 100; clean
    $WRAP "$BIN" ptr 10.1.0.0/20 10.2.0.0/16 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --rate 30000 \
        --passes 1 -q -o o.txt & P=$!
    fastn() { local c; c=$(grep -c '^10\.2\.' o.txt 2>/dev/null); echo "${c:-0}"; }	# o.txt may not exist yet
    for i in $(seq 1 120); do [ "$(fastn)" -ge "$wf" ] && break; sleep 0.1; done
    t=$((i * 100)); n=$(fastn); kill -INT $P 2>/dev/null; wait $P; unmock
    ok "$([ "$n" = "$wf" ] && [ $t -lt 12000 ] && echo 1)" \
       "names behind the fast server: $n/$wf after ${t} ms (< 12000; the slow server's 4096 names need 40 s)";;
S55) echo "S55 --ckpt-window caps how far work runs past a stuck checkpoint; the window shown after --resume is real"
    mock 15353 -H 3 -x 5
    maxwin() {	# run dnsfast "$@" in the background, poll st.json, print "rc maxwindow"
        rm -f st.json; $WRAP "$BIN" "$@" & local p=$! m=0 v
        while kill -0 $p 2>/dev/null; do
            v=$(py "import json
try: print(json.load(open('st.json'))['units']['window'])
except Exception: print(0)"); [ "$v" -gt "$m" ] && m=$v; sleep 0.2; done
        wait $p; echo "$? $m"; }
    # 4 x 16384 slots, so the slots (20 % of the tasks never answered) are not what stops the producer
    A="ptr 10.0.0.0/15 -r $R --resolver-rate 0 --no-auth --passes 1 -t 4 --window 16384 --timeout 1000 --min-timeout 1000 --max-timeout 2000 --retries 2 --stats 1 --stats-file st.json -o o.txt"
    clean; read r1 w1 < <(maxwin $A --ckpt-window 65536)
    clean; read r2 w2 < <(maxwin $A)
    # a hard stop (two signals): a soft one may finish everything in its 3 s
    clean; $WRAP "$BIN" $A & P=$!; armed $P; sleep 1.5; kill -INT $P; sleep 0.2; kill -INT $P; wait $P; r3=$?
    read r4 w4 < <(maxwin $A --resume)
    ok "$([ $r1 = 2 ] && [ "$w1" -gt 0 ] && [ "$w1" -le 65536 ] && [ $r2 = 2 ] && [ "$w2" -gt 65536 ] && [ $r3 = 130 ] && [ $r4 = 2 ] && [ "$w4" -gt 0 ] && [ "$w4" -le 1048576 ] && echo 1)" \
       "max window: --ckpt-window 65536: $w1 (rc $r1), default: $w2 (rc $r2, want > 65536); after --resume: $w4 (rc $r3/$r4, want > 0)"; unmock;;
S56) w=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0))")
    echo "S56 lame /24s whose servers come back: the first answered check lifts the cut, pass 2 asks what was cut before"
    mock 15353 -H 3 -L 4 -Q 8; mock 15354 -H 3 -A -L 4 -Q 8; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --lame-audit 8 --passes 2 -o o.txt 2>err.txt; rc=$?; unmock
    un=$(grep -o '[0-9]* /24s are no longer cut' err.txt | head -1 | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${un:-x}" = 4 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w after 2 passes, cuts lifted: ${un:-0}/4";;
S57) npy="def f(x):
    x^=x>>16; x=(x*0x85ebca6b)&0xffffffff; x^=x>>13; x=(x*0xc2b2ae35)&0xffffffff; return x^(x>>16)
r=range(167837696,167837696+262144)"
    base=$(py "$npy
print(sum(1 for ip in r if ip%3==0 and ((ip>>8&255)%4!=3 or f(ip)%8==0)))")
    w=$(py "print(sum(1 for ip in range(167837696,167837696+262144) if ip%3==0))")
    echo "S57 a server that says NXDOMAIN for /24s that hold names: the first check that finds a PTR lifts the cut for the rest of the /24"
    # a /14 with a small checkpoint window: like a real sweep, the producer is far
    # from most addresses of a /24 when its first check comes back
    mock 15353 -H 3 -X 4 -Y; mock 15354 -H 3 -A -X 4 -Y; clean
    D ptr 10.1.0.0/14 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --nx-audit 8 --passes 1 --ckpt-window 65536 -o o.txt 2>err.txt; rc=$?; unmock
    n=$(uniq1 o.txt); un=$(grep -o '[0-9]* /24s are no longer cut' err.txt | head -1 | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$n" -gt $((base + (w - base) / 2)) ] && [ "$n" -le "$w" ] && [ "${un:-x}" = 256 ] && echo 1)" \
       "rc=$rc names=$n (a cut never lifted finds $base, all: $w; want over half of the difference back), cuts lifted: ${un:-0}/256";;
S58) sf=$(count 22 "ip%3==1"); okn=$((1024 - sf))
    echo "S58 --servfail-retries: exact queries per SERVFAIL name; the NS discovery retries a SERVFAIL once"
    rx() { grep -o 'rx [0-9]*' mock.$1.log | tail -1 | cut -d' ' -f2; }
    q=""
    for n in 1 0 default; do
        mock 15353 -H 3 -S 3; clean
        a=(--servfail-retries $n); [ $n = default ] && a=()
        D ptr 10.0.0.0/22 -r $R --resolver-rate 0 --no-auth --passes 1 -q "${a[@]}" -o o.txt; rc=$?
        unmock; q="$q $n:$(rx 15353):rc$rc:lost$(nlines o.txt.lost)"
    done
    mock 15353 -H 3 -L 4; mock 15354 -H 3 -A -L 4; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --lame-audit 0 --passes 1 -q -o o.txt; rc=$?
    unmock; disc=$(rx 15353)
    ok "$([ "$q" = " 1:$((okn + 2 * sf)):rc2:lost$sf 0:$((okn + sf)):rc2:lost$sf default:$((okn + 7 * sf)):rc2:lost$sf" ] && [ $rc = 2 ] && [ "$disc" = 31 ] && echo 1)" \
       "resolver queries (want 1:$((okn + 2 * sf)) 0:$((okn + sf)) default:$((okn + 7 * sf)), lost $sf):$q; discovery with 4 lame /24s: $disc queries (want 31; 47 before)";;
S59) w=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0 and (ip>>8&255)%4 in (0,1)))")
    echo "S59 --resume reuses the NS discovery from FILE.authns (not one discovery query); a damaged cache is discovered again; the file goes with the job"
    rx() { grep -o 'rx [0-9]*' mock.$1.log | tail -1 | cut -d' ' -f2; }
    A="ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 200 --lame-audit 0 --nx-audit 0 --passes 1 --stats 0 -o o.txt"
    first() {	# discovery, then interrupted early in the PTR pass (200 q/s per server: ~10 s of work)
        clean; mock 15353 -H 3 -X 4 -L 4; mock 15354 -H 3 -A -X 4 -L 4
        $WRAP "$BIN" $A 2>/dev/null & local p=$!; armed $p; sleep 2; kill -INT $p; wait $p; local r=$?; unmock; echo $r; }
    r1=$(first); c1=$([ -s o.txt.authns ] && echo yes || echo no)
    mock 15353 -H 3 -X 4 -L 4; mock 15354 -H 3 -A -X 4 -L 4
    D $A --resume 2>err.txt; r2=$?; unmock; q2=$(rx 15353); n2=$(uniq1 o.txt)
    l2=$(grep -c 'loaded from o.txt.authns' err.txt); g2=$([ -e o.txt.authns ] && echo kept || echo gone)
    r3=$(first)
    printf '\377' | dd of=o.txt.authns bs=1 seek=300 conv=notrunc 2>/dev/null
    mock 15353 -H 3 -X 4 -L 4; mock 15354 -H 3 -A -X 4 -L 4
    D $A --resume 2>err.txt; r4=$?; unmock; q4=$(rx 15353); n4=$(uniq1 o.txt)
    w4=$(grep -c 'o.txt.authns not used (damaged' err.txt)
    ok "$([ $r1 = 130 ] && [ $c1 = yes ] && [ $r2 = 2 ] && [ "$q2" = 0 ] && [ $l2 = 1 ] && [ "$n2" = "$w" ] && [ $g2 = gone ] && [ $r3 = 130 ] && [ $r4 = 2 ] && [ "$q4" -gt 0 ] && [ $w4 = 1 ] && [ "$n4" = "$w" ] && echo 1)" \
       "interrupted rc=$r1 cache=$c1; resume rc=$r2, resolver queries $q2 (want 0), loaded=$l2, names=$n2/$w, cache $g2 afterwards; damaged: rc=$r3/$r4 warned=$w4, discovered again ($q4 queries), names=$n4/$w";;
S60) w=$(py "print(sum(1 for ip in range(167837696,167837696+1024) if ip%3==0))")
    echo "S60 --no-tcp-pipeline: slips (ip%5==4, every time) are retried over UDP, then the resolver asks; never TCP"
    mock 15353 -H 3; mock 15354 -H 3 -A -C 5; clean
    D ptr 10.1.0.0/22 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --no-tcp-pipeline --timeout 200 --max-timeout 400 -o o.txt 2>err.txt; rc=$?
    unmock; atcp=$(grep -o 'tcp [0-9]*$' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    slip=$(grep -o '[0-9]* slip' err.txt | tail -1 | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${atcp:-x}" = 0 ] && [ "${slip:-0}" -gt 0 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, TCP to the slipping server=${atcp:-?} (want 0), slips=${slip:-?}";;
S61) w=$(py "print(sum(1 for ip in range(167837696,167837696+16384) if ip%3==0))")
    echo "S61 a server answers 300 UDP queries/s and slips the rest (RRL slip 1, as measured on a real ISP): over TCP the /18 takes seconds"
    mock 15353 -H 3; mock 15354 -H 3 -A -r 300 -y; clean
    t0=$(date +%s%N); D ptr 10.1.0.0/18 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -t 4 -o o.txt 2>err.txt; rc=$?; t=$(( ($(date +%s%N) - t0) / 1000000 ))
    unmock; conns=$(grep -o 'tcpconn [0-9]*' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    fb=$(grep -o '[0-9]* fallback' err.txt | tail -1 | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${conns:-99}" -le 8 ] && [ "${fb:-x}" = 0 ] && [ $t -lt 15000 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w in ${t} ms (< 15000; 16384 queries at 300/s need 55 s over UDP), connections=${conns:-?} (<= 8), fallback=${fb:-?}";;
S62) w=$(py "print(sum(1 for ip in range(167837696,167837696+4096) if ip%3==0))")
    echo "S62 every UDP query slips and the server closes each TCP connection after 50 answers: reconnects, nothing lost or doubled"
    mock 15353 -H 3; mock 15354 -H 3 -A -r 1 -y -k 50; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -t 4 -o o.txt 2>err.txt; rc=$?
    unmock; conns=$(grep -o 'tcpconn [0-9]*' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "$(nlines o.txt)" = "$w" ] && [ ! -e o.txt.lost ] && [ "${conns:-0}" -ge 20 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, lines=$(nlines o.txt) (no duplicates), connections=${conns:-?} (>= 20: 50 answers each)";;
S63) w=$(py "print(sum(1 for ip in range(167837696,167837696+1024) if ip%3==0))")
    echo "S63 every UDP query slips and TCP is refused: TCP is given up for the server, the resolver answers; no hang"
    mock 15353 -H 3; mock 15354 -H 3 -A -r 1 -y -G; clean
    t0=$(date +%s%N); D ptr 10.1.0.0/22 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --timeout 200 --max-timeout 400 -o o.txt 2>err.txt; rc=$?; t=$(( ($(date +%s%N) - t0) / 1000000 ))
    unmock; fb=$(grep -o '[0-9]* fallback' err.txt | tail -1 | cut -d' ' -f1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${fb:-0}" -gt 0 ] && [ $t -lt 30000 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, fallback=${fb:-?} (> 0), ${t} ms (< 30000)";;
S64) echo "S64 TCP answers come out of order: every answer still lands on its own name"
    mock 15353 -H 3; mock 15354 -H 3 -A -r 1 -y -o; clean
    D ptr 10.1.0.0/20 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -t 2 -o o.txt 2>err.txt; rc=$?
    unmock; res=$(py "
import ipaddress
want = {str(ipaddress.IPv4Address(ip)) for ip in range(167837696, 167837696 + 4096) if ip % 3 == 0}
got, bad = set(), 0
for l in open('o.txt'):
    ip, name = l.split()[:2]
    a, b, c, d = ip.split('.')
    bad += name.rstrip('.') != 'host-%s-%s-%s-%s.example.net' % (a, b, c, d)
    got.add(ip)
print('ok' if got == want and not bad else 'got %d/%d, %d wrong names' % (len(got), len(want), bad))
" 2>&1)
    ok "$([ $rc = 0 ] && [ "$res" = ok ] && echo 1)" "rc=$rc check: $res";;
S65) echo "S65 one server of a two-server set loses 75 % of the queries: the healthy one gets most of them"
    # the resolver tells ns2.mock.test is 127.0.0.2: the zones get the set {127.0.0.1, 127.0.0.2}
    mock 15353 -H 3 -m 127.0.0.2; mock 15354 -H 3 -A -m 127.0.0.2; mock 15354 -H 3 -A -m 127.0.0.2 -b 127.0.0.2 -l 75; clean
    w=$(py "print(sum(1 for ip in range(167837696,167837696+65536) if ip%3==0))")
    : > mock.15354.log
    D ptr 10.1.0.0/16 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 --rate 15000 -t 4 -o o.txt 2>err.txt; rc=$?
    unmock; rxs=$(grep -o 'rx [0-9]*' mock.15354.log | cut -d' ' -f2 | tr '\n' ' ')
    # stopped in start order: the healthy server's line first, the lossy one's last
    bad=$(grep -o 'rx [0-9]*' mock.15354.log | tail -1 | cut -d' ' -f2)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "${bad:-99999}" -lt 19660 ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, queries to the lossy server=${bad:-?} (< 19660 = 30 % of 65536; healthy, lossy: $rxs)";;
S66) echo "S66 four resolvers: every /24 goes to one of them (its delegation is cached once), the load is even"
    for a in 1 2 3 4; do mock 15353 -H 3 -b 127.0.0.$a -w q.$a.txt; done; clean
    D ptr 10.0.0.0/16 -r 127.0.0.1:15353,127.0.0.2:15353,127.0.0.3:15353,127.0.0.4:15353 --resolver-rate 0 --no-auth -q -o o.txt; rc=$?
    unmock; res=$(py "
import collections
own = collections.defaultdict(set); per = []
for a in (1, 2, 3, 4):
    n = 0
    for l in open('q.%d.txt' % a):
        lab = l.strip().split('.')
        if len(lab) >= 6 and lab[4] == 'in-addr':
            own['.'.join(lab[1:4])].add(a); n += 1
    per.append(n)
tot = sum(per)
shared = sum(1 for v in own.values() if len(v) > 1)
even = all(0.15 * tot <= n <= 0.35 * tot for n in per)
print('ok' if tot and not shared and even and len(own) == 256 else
      '/24s seen by more than one resolver: %d of %d, queries per resolver %s' % (shared, len(own), per))
" 2>&1)
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = 21845 ] && [ "$res" = ok ] && echo 1)" "rc=$rc names=$(uniq1 o.txt)/21845, $res";;
S67) echo "S67 four resolvers that never put SOA into NODATA: the TCP re-ask goes to the resolver that answered (its cache), each one's guard trips"
    for a in 1 2 3 4; do mock 15353 -H 1 -Z -b 127.0.0.$a -w q.$a.txt; done; clean
    awk 'BEGIN{for(i=0;i<3000;i++) printf "h%05d.lab.test\n", i}' > n.txt
    t0=$(date +%s%N)
    D resolve -l n.txt -T AAAA -r 127.0.0.1:15353,127.0.0.2:15353,127.0.0.3:15353,127.0.0.4:15353 --all -o o.txt 2>err.txt; rc=$?
    ms=$(( ($(date +%s%N) - t0) / 1000000 )); unmock
    nd=$(grep -c '	NODATA$' o.txt); tcp=$(grep -o '[0-9]* via TCP' err.txt | tail -1)
    # names asked by more than one resolver: a re-ask that went to a resolver without the answer
    # (a few UDP retries could do it too, none expected from local mocks)
    multi=$(for a in 1 2 3 4; do sort -u q.$a.txt; done | sort | uniq -d | wc -l); guards=$(grep -c 'not re-asking' err.txt)
    ok "$([ $rc = 0 ] && [ "$nd" = 3000 ] && [ "$multi" -le 3 ] && [ "$guards" = 4 ] && { [ $UNDER_VG = 1 ] || [ $ms -lt 8000 ]; } && echo 1)" \
       "rc=$rc NODATA=$nd/3000, $tcp, names asked by 2+ resolvers: $multi, guard messages: $guards/4, ${ms} ms";;
S68) echo "S68 a resolver that loses 15 % and fell to the rate floor (silent for its first 3 s) climbs again: its loss is learned there"
    # stopped before the start: the rate falls to the floor before any base loss is learned,
    # as for a server that has sat at the floor long enough for its base to decay
    mock 15353 -H 3 -l 15; clean; kill -STOP ${pids[0]}
    $WRAP "$BIN" ptr 10.0.0.0/16 -r $R --resolver-rate 2000 --no-auth -v --passes 1 -o o.txt 2>err.txt & P=$!; armed $P
    sleep 3; kill -CONT ${pids[0]}; off=$(stat -c %s err.txt); up=no
    for i in $(seq 1 80); do	# 40 s; the old controller stayed at 50 q/s for good
        tail -c +$((off + 1)) err.txt | grep -qE 'rate 127\.0\.0\.1:15353: .* -> [1-9][0-9]{2,} q/s' && { up=yes; break; }
        kill -0 $P 2>/dev/null || break; sleep 0.5
    done
    kill -INT $P 2>/dev/null; wait $P; rc=$?
    learned=$(tail -c +$((off + 1)) err.txt | grep -c 'learned as the base')
    ok "$([ $up = yes ] && [ "$learned" -ge 1 ] && echo 1)" \
       "rate >= 100 q/s again within 40 s: $up, loss learned at the floor: $learned time(s), rc=$rc"; unmock;;
S69) w=$(py "print(sum(1 for ip in range(167837696,167837696+16384) if ip%3==0))")
    echo "S69 a server ended its first 4 TCP connections after 5 answers, then serves every query: the limit per connection grows back"
    mock 15353 -H 3; mock 15354 -H 3 -A -r 1 -y -k 5:4; clean
    D ptr 10.1.0.0/18 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 0 -t 4 -o o.txt 2>err.txt; rc=$?
    unmock; conns=$(grep -o 'tcpconn [0-9]*' mock.15354.log 2>/dev/null | tail -1 | cut -d' ' -f2)
    # a limit of 5 kept for good needs ~3300 connections for the /18; a quarter more every 8 clean ones, ~200
    lim=400; [ $UNDER_VG = 1 ] && lim=1600
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "$(nlines o.txt)" = "$w" ] && [ ! -e o.txt.lost ] && [ "${conns:-99999}" -le $lim ] && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, lines=$(nlines o.txt) (no duplicates), connections=${conns:-?} (<= $lim; a limit of 5 for good: ~3300)";;
S70) w=$(py "print(sum(1 for ip in range(167837696,167837696+32768) if ip%3==0))")
    echo "S70 a server stalls 1.8 s with TCP queries in flight: those connections are given up, but late answers teach no limit per connection"
    mock 15353 -H 3; mock 15354 -H 3 -A -r 1 -y; clean; rm -f s70.json
    $WRAP "$BIN" ptr 10.1.0.0/17 -r $R --resolver-rate 0 --auth-port 15354 --auth-rate 4000 -t 4 -v --passes 1 \
        --stats-file s70.json -o o.txt 2>err.txt & P=$!; armed $P
    sleep 2; kill -STOP ${pids[1]}; sleep 1.8; kill -CONT ${pids[1]}
    wait $P; rc=$?; unmock
    learned=$(grep -c 'per connection from now on' err.txt)
    drop=$(py "import json; print(json.load(open('s70.json'))['totals']['tcpdrop'])" 2>/dev/null)
    # under Valgrind the stall may come before any TCP: only the learning is checked there
    ok "$([ $rc = 0 ] && [ "$(uniq1 o.txt)" = "$w" ] && [ "$learned" = 0 ] && { [ $UNDER_VG = 1 ] || [ "${drop:-0}" -ge 1 ]; } && echo 1)" \
       "rc=$rc names=$(uniq1 o.txt)/$w, connections given up with queries in flight: ${drop:-?} (>= 1), limits learned from them: $learned (want 0)";;
*) echo "unknown scenario $S";;
esac
done
echo "scenarios: $PASS passed, $FAIL failed"
[ $FAIL = 0 ]
