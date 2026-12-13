#!/usr/bin/env bash
# memcheck.sh [unit] [scenarios] [chaos] [live] - Valgrind memcheck (SCEN="S1 S2" picks
# scenarios, CHAOS="K1" picks chaos.sh parts; chaos is not in the default set).
#
# LeakSanitizer cannot run on this VM (it needs ptrace, which Yama and
# SELinux refuse even to root), so leaks, file descriptor leaks and reads
# of uninitialised memory are checked with Valgrind on BUILD=memcheck
# (-O1 -g3, invariants on, no sanitizer runtime).
#
# Every dnsfast process writes its own log; a run passes when no log has
# an error, a definitely/indirectly/possibly lost block, or a descriptor
# left open at exit. Scenario timings are 20-50x slower under Valgrind, so
# a scenario that fails only on its timing is reported but is not a
# memory finding.
#
# VALGRIND: the binary; else ~/toolchain/valgrind (an rpm extracted without
# root, VG_HOME), else the valgrind in PATH.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$HERE/..
VG_HOME=${VG_HOME:-$HOME/toolchain/valgrind}
if [ -n "${VALGRIND:-}" ]; then
    VG=$VALGRIND
elif [ -x "$VG_HOME/usr/bin/valgrind" ]; then
    VG=$VG_HOME/usr/bin/valgrind
    export VALGRIND_LIB=${VALGRIND_LIB:-$VG_HOME/usr/libexec/valgrind}
elif ! VG=$(command -v valgrind); then
    echo "memcheck: no valgrind: set VALGRIND or install it" >&2
    exit 1
fi
BIN=$ROOT/build-memcheck/dnsfast
LOGS=${LOGS:-$ROOT/build-memcheck/vg}
rm -rf "$LOGS"; mkdir -p "$LOGS"

VGOPT="--leak-check=full --show-leak-kinds=definite,indirect,possible \
--errors-for-leak-kinds=definite,indirect,possible --track-origins=yes \
--track-fds=yes --num-callers=30 --error-exitcode=99 --child-silent-after-fork=yes"

# a wrapper so scripts can treat it as the dnsfast binary
WR=$LOGS/dnsfast-vg
cat > "$WR" <<EOF
#!/usr/bin/env bash
exec "$VG" $VGOPT --log-file="$LOGS/vg.%p.log" "$BIN" "\$@"
EOF
chmod +x "$WR"

verdict() {	# scan all logs, print findings, return 1 if any
    local bad=0 f n
    n=$(ls "$LOGS"/vg.*.log 2>/dev/null | wc -l)
    for f in "$LOGS"/vg.*.log; do
        [ -f "$f" ] || continue
        if grep -qE 'ERROR SUMMARY: [1-9]|definitely lost: [1-9]|indirectly lost: [1-9]|possibly lost: [1-9]' "$f" ||
           awk '/^==[0-9]+== Open file descriptor [0-9]+:/ {fd=$5; sub(":","",fd); if (fd > 2) {getline; if ($0 !~ /inherited from parent/) bad=1}} END {exit !bad}' "$f"; then
            bad=$((bad + 1))
            echo "---- $f: $(grep -m1 -E 'Command:' "$f" | cut -c1-200)"
            grep -E 'Invalid|uninitialised|Conditional jump|Syscall param|lost in loss record|Open file descriptor|ERROR SUMMARY|^==[0-9]+==    (at|by) ' "$f" | head -40
        fi
    done
    echo "valgrind: $n processes checked, $bad with findings"
    if [ "$n" = 0 ]; then
        echo "valgrind: no process was checked: did valgrind run at all?"
        return 1
    fi
    [ $bad = 0 ]
}

rc=0
for part in ${*:-unit scenarios live}; do case $part in
unit)
    echo "== unit under valgrind"
    "$VG" $VGOPT --log-file="$LOGS/vg.unit.%p.log" "$ROOT/build-memcheck/unit" | tail -1 ;;
scenarios)
    echo "== scenarios under valgrind (timings are not findings)"
    UNDER_VG=1 WRAP= "$HERE/scenarios.sh" "$WR" ${SCEN:-} 2>&1 | grep -E '^S[0-9]|PASS|FAIL|scenarios:' ;;
chaos)
    # damaged replies (mock -R) and RFC breakers (mock -M); a chaos-level
    # "hang" here is Valgrind's slowness, the memory verdict is below
    echo "== chaos ${CHAOS:-K1} under valgrind"
    PARTS=${CHAOS:-K1} WRAP= "$HERE/chaos.sh" "$WR" 2 2>&1 | grep -E '^K[0-9]|FAIL|chaos:' ;;
live)
    echo "== live tests under valgrind"
    OUT=$LOGS/live DNSFAST=$WR "$HERE/live.sh" L0 L1 L2 L3 L4 L5 L6 2>&1 | grep -v summary
    python3 -I "$HERE/livecmp.py" "$LOGS/live" 2>&1 | grep -E '^==|^  (dnsfast|tool)' ;;
esac; done
verdict || rc=1
exit $rc
