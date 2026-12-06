#!/usr/bin/env python3
"""tm.py OUT CMD... - run CMD, write 'wall user sys maxrss_kb' to OUT (GNU time is not installed)."""
import os, resource, subprocess, sys, time
t = time.monotonic()
rc = subprocess.call(sys.argv[2:])
r = resource.getrusage(resource.RUSAGE_CHILDREN)
with open(sys.argv[1], 'w') as f:
    f.write(f"{time.monotonic() - t:.2f} {r.ru_utime:.2f} {r.ru_stime:.2f} {r.ru_maxrss}\n")
sys.exit(rc)
