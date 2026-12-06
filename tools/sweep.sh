#!/bin/sh
# DNS sweeps that find scanner addresses, run with dnsfast (tools/dnsfast).
#
# usage: tools/sweep.sh ptr AS63949 [AS ...] [-- DNSFAST_OPTIONS]
#        tools/sweep.sh irp [END] [-- DNSFAST_OPTIONS]
#        tools/sweep.sh known FILE
#
#   ptr    PTR of every IPv4 address the ASes announce (prefixes from RIPEstat, else RADB/NTT/RIPE whois).
#          The queries go straight to the authoritative servers of each /24 (RD=0, no public resolver),
#          3 passes, shuffled order. Then `known` runs on the result.
#   irp    A records of cloud-scanner-%08x.internet-research-project.net for the suffixes 0 .. END-1
#          (default END 65536; the full space is 4294967296). Goes through public resolvers: keep it small.
#   known  match a ptr result against the `rdns` patterns of the records (tools/known_ptr.py):
#          `new` lines are addresses no record has yet, candidates to check by hand.
#
# Output: $SWEEP_DIR/<job>/ (default ~/.cache/scannersdb/sweep), job = ptr-AS63949, irp-65536, ...
#   prefixes.txt  ptr.txt / a.txt  *.lost (no answer after the last pass)  known.tsv
# An interrupted job (Ctrl-C, network loss) continues where it stopped: run the same command again.
# A finished job is not overwritten: remove its folder to sweep again.
#
# Environment: DNSFAST (binary, default tools/dnsfast/dnsfast, then dnsfast in PATH),
#              SWEEP_DIR, SCDB_CACHE (base folder, default ~/.cache/scannersdb).
# Useful options after `--`: --auth-rate Q (per authoritative server, 1000), --rate Q (global ceiling),
#   -r FILE|ip,... (resolvers; default the 12 built-in public ones), -t N (threads), -q.
set -eu
here=$(cd "$(dirname "$0")" && pwd)

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
die() { echo "sweep.sh: $*" >&2; exit 1; }

dnsfast=${DNSFAST:-}
if [ -z "$dnsfast" ]; then
    if [ -x "$here/dnsfast/dnsfast" ]; then dnsfast=$here/dnsfast/dnsfast
    elif command -v dnsfast >/dev/null 2>&1; then dnsfast=dnsfast
    fi
fi
base=${SWEEP_DIR:-${SCDB_CACHE:-$HOME/.cache/scannersdb}/sweep}

need_dnsfast() {
    [ -n "$dnsfast" ] || die "dnsfast not found: run tools/dnsfast/build.sh or set DNSFAST"
}

# job FOLDER RESULT: create the folder; set $resume for an interrupted job, stop on a finished one
job() {
    dir=$base/$1
    out=$dir/$2
    mkdir -p "$dir"
    # one run per job: a second one would write the same output and checkpoint
    exec 9>"$dir/.lock"
    flock -n 9 || die "another sweep is running in $dir"
    resume=
    if [ -e "$out.ckpt" ]; then
        resume=--resume
        echo "sweep.sh: resuming $out"
    elif [ -s "$out" ]; then
        die "$out is a finished job; remove $dir to sweep again"
    fi
}

# run dnsfast; exit code 2 only means some tasks stayed unanswered (listed in .lost)
run() {
    rc=0
    "$dnsfast" "$@" || rc=$?
    case $rc in
    0) ;;
    2) echo "sweep.sh: some queries got no answer, see $out.lost" >&2 ;;
    130) die "interrupted; run the same command again to continue" ;;
    *) exit "$rc" ;;
    esac
}

[ $# -gt 0 ] || usage 1
cmd=$1; shift
case $cmd in
ptr)
    need_dnsfast
    ases= name=
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do
        case $1 in
        [Aa][Ss][0-9]*) ases="$ases $1"; name="$name-$(printf %s "$1" | tr a-z A-Z)" ;;
        *) die "not an AS number: $1" ;;
        esac
        shift
    done
    [ -n "$ases" ] || die "ptr: give at least one AS, e.g. AS63949"
    [ $# -gt 0 ] && shift  # the --
    job "ptr$name" ptr.txt
    if [ ! -s "$dir/prefixes.txt" ]; then
        # shellcheck disable=SC2086  # one word per AS
        "$dnsfast" asn $ases --aggregate >"$dir/prefixes.tmp"
        [ -s "$dir/prefixes.tmp" ] || die "no IPv4 prefixes for$ases"
        mv "$dir/prefixes.tmp" "$dir/prefixes.txt"
    fi
    echo "sweep.sh: $(wc -l <"$dir/prefixes.txt") prefixes, $("$dnsfast" cidr "$dir/prefixes.txt" --count) addresses"
    run ptr -i "$dir/prefixes.txt" -o "$out" $resume "$@"
    python3 "$here/known_ptr.py" "$out" >"$dir/known.tsv"
    echo "sweep.sh: $out, matches in $dir/known.tsv"
    ;;
irp)
    need_dnsfast
    end=65536
    if [ $# -gt 0 ] && [ "$1" != "--" ]; then end=$1; shift; fi
    [ $# -gt 0 ] && shift  # the --
    job "irp-$end" a.txt
    run gen -f 'cloud-scanner-%08x.internet-research-project.net' -e "$end" -o "$out" $resume "$@"
    echo "sweep.sh: $(wc -l <"$out") answers in $out"
    ;;
known)
    [ $# -eq 1 ] || die "known: give one ptr result file"
    python3 "$here/known_ptr.py" "$1"
    ;;
-h|--help) usage ;;
*) usage 1 ;;
esac
