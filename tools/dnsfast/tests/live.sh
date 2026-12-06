#!/usr/bin/env bash
# live.sh [L1..L7] - 1:1 live comparison of dnsfast with massdns, dnsx,
# mapcidr, hexsweep and ptrsweep on the same inputs and the same resolvers.
#
#   L0 cold cache, 300 NX names     L1 resolve A, 306 names          L2 8 other types, same names
#   L3 PTR of 8 public /24s          L4 brute 238 words x 4 zones (2 wildcard)
#   L5 gen vs hexsweep               L6 wildcard zone detection
#   L7 cidr vs mapcidr (offline, exact)
#
# Every tool gets the same resolver file (Cloudflare 1.1.1.1 + 1.0.0.1, one
# anycast service, so answers are comparable). Volumes are small on purpose:
# a few thousand queries per tool and test. Raw outputs and times go to OUT;
# livecmp.py compares them and checks every disagreement with dig.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
IN=$HERE/live
DF=${DNSFAST:-$HERE/../dnsfast}
DNSX=${DNSX:-$HOME/bin/dnsx}
MASSDNS=${MASSDNS:-$HOME/bin/massdns}
MAPCIDR=${MAPCIDR:-$HOME/bin/mapcidr}
HEXSWEEP=${HEXSWEEP:-$HOME/hexsweep-new/hexsweep}
PTRSWEEP=${PTRSWEEP:-$HOME/hexsweep-new/ptrsweep}
OUT=${OUT:-$IN/out}
RES=${RES:-1.1.1.1,1.0.0.1}
mkdir -p "$OUT"; cd "$OUT" || exit 1
tr ',' '\n' <<< "$RES" > res.txt
tm() { local n=$1; shift; python3 -I "$HERE/tm.py" "t_$n.txt" "$@"; }
say() { printf '%s %s\n' "$(date +%T)" "$*" >&2; }

# names never asked before: random labels under 30 zones, a fresh set per
# tool, so every tool meets a cold resolver cache (answer = NXDOMAIN)
L0Z="google.com microsoft.com apple.com amazon.com mozilla.org python.org kernel.org debian.org ietf.org iana.org ripe.net arin.net cloudflare.com github.com gitlab.com yandex.ru mail.ru vk.com bbc.co.uk cnn.com nytimes.com reuters.com mit.edu stanford.edu ox.ac.uk ethz.ch nasa.gov europa.eu who.int archive.org"
cold() { for z in $L0Z; do for i in 1 2 3 4 5 6 7 8 9 10; do
    echo "c$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n')-$1.$z"; done; done > "L0_$1.in"; }
L0() {
    say "L0 cold cache: 300 fresh NXDOMAIN names per tool"
    cold dnsfast; cold dnsx; cold massdns
    tm L0_dnsfast "$DF" resolve -l L0_dnsfast.in -r res.txt -T A -j -q --no-lost \
        --rcode NOERROR,NODATA,NXDOMAIN,SERVFAIL,REFUSED,TIMEOUT > L0_dnsfast.json
    tm L0_dnsx "$DNSX" -l L0_dnsx.in -r res.txt -a -silent -nc -duc \
        -rcode noerror,nxdomain,servfail,refused > L0_dnsx.rc
    tm L0_massdns "$MASSDNS" -q -r res.txt -t A -o Je -w L0_massdns.json L0_massdns.in 2>/dev/null
}

# one unmeasured pass first, so no tool pays for a cold cache in L1/L2
warm() { "$MASSDNS" -q -r res.txt -t "$1" -o J "$IN/domains.txt" >/dev/null 2>&1; }

L1() {
    say "L1 resolve A"
    warm A
    tm L1_dnsfast "$DF" resolve -l "$IN/domains.txt" -r res.txt -T A -j -q --no-lost \
        --rcode NOERROR,NODATA,NXDOMAIN,SERVFAIL,REFUSED,TIMEOUT > L1_dnsfast.json
    tm L1_dnsx "$DNSX" -l "$IN/domains.txt" -r res.txt -a -json -omit-raw -silent -nc -duc > L1_dnsx.json
    "$DNSX" -l "$IN/domains.txt" -r res.txt -a -silent -nc -duc \
        -rcode noerror,nxdomain,servfail,refused > L1_dnsx.rc
    tm L1_massdns "$MASSDNS" -q -r res.txt -t A -o Je -w L1_massdns.json "$IN/domains.txt" 2>/dev/null
}

L2T="AAAA CNAME MX NS TXT SOA CAA SRV"
L2() {
    say "L2 resolve $L2T"
    for t in $L2T; do warm $t; done
    tm L2_dnsfast "$DF" resolve -l "$IN/domains.txt" -r res.txt -T "${L2T// /,}" -j -q --no-lost \
        --rcode NOERROR,NODATA,NXDOMAIN,SERVFAIL,REFUSED,TIMEOUT > L2_dnsfast.json
    tm L2_dnsx "$DNSX" -l "$IN/domains.txt" -r res.txt -aaaa -cname -mx -ns -txt -soa -caa -srv \
        -json -omit-raw -silent -nc -duc > L2_dnsx.json
    # massdns takes one type per run
    tm L2_massdns bash -c 'for t in '"$L2T"'; do "$0" -q -r res.txt -t $t -o Je "$1" 2>/dev/null; done' \
        "$MASSDNS" "$IN/domains.txt" > L2_massdns.json
}

L3R="1.1.1.0/24 8.8.8.0/24 9.9.9.0/24 208.67.222.0/24 45.33.87.0/24 45.56.104.0/24 77.88.8.0/24 64.233.160.0/24"
L3() {
    say "L3 PTR $L3R"
    tr ' ' '\n' <<< "$L3R" > L3_cidr.txt
    "$DF" cidr -i L3_cidr.txt --expand > L3_ips.txt
    awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}' L3_ips.txt > L3_names.txt
    rm -f L3_dnsfast.txt* L3_dnsfast_ra.txt*
    tm L3_dnsfast "$DF" ptr -i L3_cidr.txt -r res.txt -q -o L3_dnsfast.txt
    tm L3_dnsfast_ra "$DF" ptr -i L3_cidr.txt -r res.txt -q --no-auth -o L3_dnsfast_ra.txt
    tm L3_ptrsweep "$PTRSWEEP" -i L3_cidr.txt -r "$RES" -q -o L3_ptrsweep.txt
    tm L3_ptrsweep_auth "$PTRSWEEP" -i L3_cidr.txt --auth -q -o L3_ptrsweep_auth.txt
    tm L3_dnsx "$DNSX" -l L3_ips.txt -r res.txt -ptr -json -omit-raw -silent -nc -duc > L3_dnsx.json
    tm L3_massdns "$MASSDNS" -q -r res.txt -t PTR -o Je -w L3_massdns.json L3_names.txt 2>/dev/null
}

L4Z="mozilla.org python.org wordpress.com github.io"
L4() {
    say "L4 brute $L4Z"
    tr ' ' '\n' <<< "$L4Z" > L4_zones.txt
    awk 'NR==FNR{w[++n]=$0; next} {for(i=1;i<=n;i++) print w[i]"."$0}' "$IN/words.txt" L4_zones.txt > L4_names.txt
    rm -f L4_dnsfast.json*
    tm L4_dnsfast "$DF" brute -w "$IN/words.txt" -d L4_zones.txt -r res.txt -j -q -o L4_dnsfast.json
    tm L4_dnsx "$DNSX" -d L4_zones.txt -w "$IN/words.txt" -r res.txt -a -auto-wildcard -json -omit-raw \
        -silent -nc -duc > L4_dnsx.json 2>L4_dnsx.err
    tm L4_dnsx_nofilter "$DNSX" -d L4_zones.txt -w "$IN/words.txt" -r res.txt -a -json -omit-raw \
        -silent -nc -duc > L4_dnsx_nofilter.json 2>/dev/null
    tm L4_massdns "$MASSDNS" -q -r res.txt -t A -o Je -w L4_massdns.json L4_names.txt 2>/dev/null
    # wildcard reference: 3 random labels per zone through the same resolver
    for z in $L4Z; do for i in 1 2 3; do
        l=wc$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
        dig +short +tries=3 +time=2 @1.1.1.1 "$l.$z" A | sed "s/^/$z /"
    done; done > L4_wild.txt
}

L5() {
    say "L5 gen vs hexsweep"
    # fresh IRP scanner names from the PTR test, +-128 around each value
    grep -ho 'cloud-scanner-[0-9a-f]\{8\}\.internet-research-project\.net' L3_*.txt L3_*.json 2>/dev/null |
        sort -u | head -4 | sed 's/cloud-scanner-\([0-9a-f]*\).*/\1/' > L5_hex.txt
    [ -s L5_hex.txt ] || { say "L5: no IRP names in L3 output"; return; }
    : > L5_ranges.txt
    while read -r h; do v=$((16#$h)); echo "$((v - 128)) $((v + 128))" >> L5_ranges.txt; done < L5_hex.txt
    local fmt=cloud-scanner-%08x.internet-research-project.net
    tm L5_dnsfast bash -c 'while read s e; do "$0" gen -f "$1" -s $s -e $e -r res.txt -q --no-lost; done < L5_ranges.txt' \
        "$DF" "$fmt" > L5_dnsfast.txt
    tm L5_hexsweep bash -c 'while read s e; do rm -f h.out h.out.ckpt; "$0" -f "$1" -s $s -e $e -r "$2" -q -o h.out --no-resume >/dev/null 2>&1; cat h.out; done < L5_ranges.txt' \
        "$HEXSWEEP" "$fmt" "$RES" > L5_hexsweep.txt
    rm -f h.out h.out.ckpt
}

L6() {
    say "L6 wildcard detection"
    printf '%s\n' github.io wordpress.com blogspot.com herokuapp.com netlify.app mozilla.org python.org google.com > L6_zones.txt
    tm L6_dnsfast "$DF" wildcard -l L6_zones.txt -r res.txt -j -q > L6_dnsfast.json
    for z in $(cat L6_zones.txt); do
        l=wc$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
        echo "$z $(dig +short +tries=3 +time=2 @1.1.1.1 "$l.$z" A | tr '\n' ' ')"
    done > L6_dig.txt
}

L7() {
    say "L7 cidr vs mapcidr"
    python3 -I "$HERE/livecmp.py" --cidr "$DF" "$MAPCIDR" > L7_report.txt 2>&1
}

for T in ${*:-L0 L1 L2 L3 L4 L5 L6 L7}; do "$T"; done
say "done; compare with: python3 -I $HERE/livecmp.py $OUT"
