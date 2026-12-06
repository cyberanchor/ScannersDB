#!/usr/bin/env bash
# cmp.sh [C1..C7] - dnsfast ptr vs dnsx vs massdns against mockdns.
#
# Same scenarios as the ptrsweep comparison of 2026-11-23: 10.0.0.0/16
# (65536 addresses, every 3rd has a PTR -> 21845 names) unless noted.
#   C1 clean            C2 2 transient SERVFAILs ip%7==3
#   C3 SERVFAIL ip%11==1 + never answered ip%5==2 (want 15888 names)
#   C4 resolver drops above 20k q/s    C5 10 % random loss
#   C6 answers 1.5 s late (/20, 1365)  C7 rate cap 4000 q/s (/18, ~4.1 s)
# massdns+b = massdns with 8 MiB socket buffers.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
MOCK=$HERE/mockdns
DF=$HERE/../dnsfast
DNSX=${DNSX:-$HOME/bin/dnsx}
MASSDNS=${MASSDNS:-$HOME/bin/massdns}
PORT=15353 R=127.0.0.1:15353
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsfast-cmp.XXXXXX"); cd "$W"
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
echo "$R" > res.txt
gen() {
    awk -v n="$1" 'BEGIN{for(i=0;i<n;i++) printf "10.0.%d.%d\n", int(i/256), i%256}' > ips.txt
    awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}' ips.txt > names.txt
    case $1 in 65536) echo 10.0.0.0/16;; 16384) echo 10.0.0.0/18;; 4096) echo 10.0.0.0/20;; esac > cidr.txt
}
mock() { "$MOCK" -p $PORT "$@" 2>>mock.log & MPID=$!; sleep 0.3; }
unmock() { kill -INT $MPID 2>/dev/null; wait $MPID 2>/dev/null; }
row() { read -r e u s m < t.txt
    printf '  %-10s names %6s  failed %6s  wall %6.1fs  cpu %5.1fs  rss %4d MB\n' \
        "$1" "$2" "$3" "$e" "$(awk -v a="$u" -v b="$s" 'BEGIN{print a+b}')" $((m / 1024)); }
tm() { python3 -I "$HERE/tm.py" t.txt "$@"; }
run_df() { rm -f d.txt*; tm timeout 300 "$DF" ptr -i cidr.txt -r "$R" --no-auth -q --passes 1 "$@" -o d.txt 2>/dev/null
    row dnsfast "$(cut -f1 d.txt | sort -u | wc -l)" "$( [ -f d.txt.lost ] && wc -l < d.txt.lost || echo 0)"; }
run_dnsx() { tm timeout 300 "$DNSX" -l ips.txt -ptr -json -omit-raw -silent -nc -r "$R" "$@" > x.json 2>/dev/null
    row dnsx "$(grep -c '"ptr":' x.json)" "$(grep -cE '"status_code":"(SERVFAIL|REFUSED)"' x.json)"; }
run_mass() { tm timeout 300 "$MASSDNS" -q -r res.txt -t PTR -o Je "$@" -w m.json names.txt 2>/dev/null
    row "${ML:-massdns}" "$(grep '"type":"PTR"' m.json | grep -c '"answers"')" "$(grep -vcE '"status":"(NOERROR|NXDOMAIN)"' m.json)"; }
run_mass8() { ML=massdns+b run_mass --rcvbuf 8388608 --sndbuf 8388608 "$@"; }
three() { # three MOCKARGS... -- dnsfast args
    local margs=() ; while [ "$1" != -- ]; do margs+=("$1"); shift; done; shift
    mock "${margs[@]}"; run_df --resolver-rate 0 "$@"; unmock
    mock "${margs[@]}"; run_dnsx; unmock
    mock "${margs[@]}"; run_mass; unmock
    mock "${margs[@]}"; run_mass8; unmock; }
for C in ${*:-C1 C2 C3 C4 C5 C6 C7}; do case $C in
C1) echo "C1 clean /16 (want 21845)"; gen 65536; three -H 3 --;;
C2) echo "C2 two transient SERVFAILs for ip%7==3 (want 21845)"; gen 65536; three -H 3 -F 7 --;;
C3) echo "C3 SERVFAIL ip%11==1 + drop ip%5==2 (want 15888 names, 17873 failed)"; gen 65536
    mock -H 3 -S 11 -x 5; run_df --resolver-rate 0 --timeout 500 --retries 1; unmock
    mock -H 3 -S 11 -x 5; run_dnsx -timeout 500ms -retry 2; unmock
    mock -H 3 -S 11 -x 5; run_mass -c 2; unmock
    mock -H 3 -S 11 -x 5; run_mass8 -c 2; unmock;;
C4) echo "C4 resolver limit 20000 q/s (want 21845)"; gen 65536; three -H 3 -r 20000 --;;
C5) echo "C5 10% random loss (want 21845)"; gen 65536; three -H 3 -l 10 --;;
C6) echo "C6 answers delayed 1.5 s, /20 (want 1365)"; gen 4096; three -H 3 -D 1500 --;;
C7) echo "C7 rate cap 4000 q/s, /18 (want 5461, ~4.1 s)"; gen 16384
    mock -H 3; run_df --resolver-rate 0 --rate 4000; unmock
    mock -H 3; run_dnsx -rl 4000; unmock
    echo "  massdns    has no rate option";;
esac; done
