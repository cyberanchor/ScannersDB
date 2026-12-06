#!/usr/bin/env python3
"""Match the PTR names of a sweep against the `rdns` patterns of the records.

Reads `dnsfast ptr` output (`ip<TAB>ptrname`, one per line; other lines are skipped) and prints, for every PTR that
matches a record's `rdns` pattern, a TSV line `ip  ptrname  record-id  listed|new`. `new` means the address is not in
any network of that record yet: a candidate to add (after checking it by hand, as for PR #2).

usage: python3 tools/known_ptr.py [--new-only] [FILE ...]      (no FILE or `-`: stdin)
"""
import argparse
import fileinput
import ipaddress
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scdb  # noqa: E402
from check_rdns import matches  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--new-only", action="store_true", help="print only addresses no matching record has")
    args = ap.parse_args()

    records = [r for r in scdb.load_all() if r.get("rdns")]
    # Patterns ending in a fixed suffix are tested only against names with that suffix: a full sweep has millions
    # of lines, almost none of them scanners.
    suffixes = {}
    for rec in records:
        for p in rec["rdns"]:
            p = p.lower().rstrip(".")
            tail = re.split(r"[*?\]]", p)[-1].lstrip(".")
            suffixes.setdefault(tail, []).append(rec)
    tails = sorted(suffixes, key=len, reverse=True)
    nets = {}

    seen = found = new = 0
    for line in fileinput.input(args.files or ["-"]):
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 2:
            continue
        try:
            addr = ipaddress.ip_address(parts[0])
        except ValueError:
            continue
        name = parts[1].lower().rstrip(".")
        seen += 1
        for tail in tails:
            if tail and not name.endswith(tail):
                continue
            hit = next((r for r in suffixes[tail] if matches(name, r["rdns"])), None)
            if hit is None:
                continue
            rid = hit["id"]
            if rid not in nets:
                nets[rid] = [n for fam in (4, 6) for n in scdb.nets(hit, fam)]
            listed = any(addr.version == n.version and addr in n for n in nets[rid])
            found += 1
            new += not listed
            if not (args.new_only and listed):
                print("%s\t%s\t%s\t%s" % (addr, name, rid, "listed" if listed else "new"))
            break
    print("known_ptr: %d PTR lines, %d match a record, %d of them new" % (seen, found, new), file=sys.stderr)


if __name__ == "__main__":
    main()
