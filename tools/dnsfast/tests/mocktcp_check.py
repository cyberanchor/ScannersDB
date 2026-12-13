#!/usr/bin/env python3
"""Self-test of tests/mockdns.c: persistent, pipelined TCP and the options
-o -k -i -G -t -y -T -w (see the header of mockdns.c).

  python3 -I tests/mocktcp_check.py            (MOCK=path, default tests/mockdns)
  QUICK=1 python3 -I tests/mocktcp_check.py    (fewer queries, no timing check g;
                                                for valgrind/ASan wrappers)

Starts its own mock on a free port in 15750-15799, one per check, and stops
it by PID. Exit status 1 if any check fails.
"""
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MOCK = os.environ.get("MOCK") or os.path.join(HERE, "mockdns")
QUICK = bool(os.environ.get("QUICK"))
N = 500 if QUICK else 2000
results = []
mocks = []


def report(name, ok, info):
    results.append(ok)
    print("%s %s: %s" % ("PASS" if ok else "FAIL", name, info), flush=True)


def ptr_name(i):
    return "%d.%d.0.10.in-addr.arpa" % (i % 256, i // 256)


def query(qid, name, qtype=12):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for lab in name.split("."):
        q += bytes([len(lab)]) + lab.encode()
    return q + b"\0" + struct.pack(">HH", qtype, 1)


def frame(msg):
    return struct.pack(">H", len(msg)) + msg


class Mock:
    def __init__(self, *args):
        self.port = None
        self.errf = tempfile.TemporaryFile()
        for port in range(15750, 15800):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", port))
                t.bind(("127.0.0.1", port))
            except OSError:
                continue
            finally:
                s.close()
                t.close()
            self.port = port
            break
        if self.port is None:
            raise SystemExit("no free port in 15750-15799")
        self.proc = subprocess.Popen([MOCK, "-p", str(self.port)] + list(args),
                                     stderr=self.errf)
        mocks.append(self.proc)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise SystemExit("mock exited early: rc=%s" % self.proc.returncode)
            if self.udp(query(1, "1.0.0.10.in-addr.arpa"), 0.2):
                return
        raise SystemExit("mock does not answer")

    def udp(self, msg, timeout=2.0):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(msg, ("127.0.0.1", self.port))
            return s.recvfrom(4096)[0]
        except socket.timeout:
            return None
        finally:
            s.close()

    def tcp(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return s

    def stop(self):
        """SIGINT by PID; returns (rc, stderr text)."""
        self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.errf.seek(0)
        err = self.errf.read().decode(errors="replace")
        self.errf.close()
        return self.proc.returncode, err


def read_n(s, want, timeout):
    """Read up to `want` framed messages; stops at EOF/timeout. -> (msgs, eof)."""
    msgs = []
    buf = b""
    end = time.time() + timeout
    eof = False
    while len(msgs) < want:
        left = end - time.time()
        if left <= 0:
            break
        s.settimeout(left)
        try:
            d = s.recv(65536)
        except socket.timeout:
            break
        except ConnectionError:
            eof = True
            break
        if not d:
            eof = True
            break
        buf += d
        while len(buf) >= 2:
            n = struct.unpack(">H", buf[:2])[0]
            if len(buf) < 2 + n:
                break
            msgs.append(buf[2:2 + n])
            buf = buf[2 + n:]
    return msgs, eof


def wait_eof(s, timeout):
    """-> seconds until the peer closes, or None."""
    t0 = time.time()
    s.settimeout(timeout)
    try:
        while True:
            if not s.recv(65536):
                return time.time() - t0
    except socket.timeout:
        return None
    except ConnectionError:
        return time.time() - t0


def clean_stop(name, m):
    rc, err = m.stop()
    bad = rc != 0 or "Sanitizer" in err or "runtime error" in err or "ERROR" in err
    report(name + " exit", not bad, "rc=%s%s" % (rc, "" if not bad else " stderr: " + err[:400]))
    return err


def pipelined(m, count):
    s = m.tcp()
    s.sendall(b"".join(frame(query(i + 1, ptr_name(i))) for i in range(count)))
    return s


def check_a():
    m = Mock()
    s = pipelined(m, N)
    msgs, _ = read_n(s, N, 20)
    ids = [struct.unpack(">H", x[:2])[0] for x in msgs]
    # UDP answers for the same names
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2)
    same = diff = 0
    byid = dict(zip(ids, msgs))
    for i in range(N):
        u.sendto(query(i + 1, ptr_name(i)), ("127.0.0.1", m.port))
        try:
            a = u.recvfrom(4096)[0]
        except socket.timeout:
            diff += 1
            continue
        if byid.get(i + 1) == a:
            same += 1
        else:
            diff += 1
    u.close()
    # a second round on the same connection (persistent)
    s.sendall(frame(query(60000, ptr_name(5))))
    again, _ = read_n(s, 1, 3)
    s.close()
    ok = len(msgs) == N and sorted(ids) == list(range(1, N + 1)) and diff == 0 and len(again) == 1
    report("a pipelined %d on one connection" % N, ok,
           "answers=%d unique ids=%d equal to UDP=%d differ=%d second round=%d"
           % (len(msgs), len(set(ids)), same, diff, len(again)))
    clean_stop("a", m)


def check_b():
    m = Mock("-o")
    s = pipelined(m, N)
    msgs, _ = read_n(s, N, 20)
    ids = [struct.unpack(">H", x[:2])[0] for x in msgs]
    inv = sum(1 for a, b in zip(ids, ids[1:]) if b < a)
    s.close()
    ok = len(msgs) == N and sorted(ids) == list(range(1, N + 1)) and inv > 0 and ids != sorted(ids)
    report("b -o out of order, every id once", ok,
           "answers=%d unique=%d descents=%d" % (len(msgs), len(set(ids)), inv))
    clean_stop("b", m)


def check_c():
    m = Mock("-k", "50")
    s = pipelined(m, 120)
    msgs, eof = read_n(s, 1000, 5)
    ids = [struct.unpack(">H", x[:2])[0] for x in msgs]
    s.close()
    ok = len(msgs) == 50 and eof and ids == list(range(1, 51))
    report("c -k 50 closes after exactly 50 answers", ok,
           "answers=%d eof=%s ids=%s..%s" % (len(msgs), eof, ids[:1], ids[-1:]))
    # the next connection gets its own count of 50
    s = pipelined(m, 50)
    msgs, eof = read_n(s, 1000, 5)
    s.close()
    report("c -k 50 per connection", len(msgs) == 50 and eof, "answers=%d eof=%s" % (len(msgs), eof))
    clean_stop("c", m)


def check_d():
    m = Mock("-i", "300")
    s = m.tcp()
    t = wait_eof(s, 5)
    s.close()
    s = m.tcp()
    time.sleep(0.2)
    s.sendall(frame(query(7, ptr_name(3))))
    msgs, _ = read_n(s, 1, 2)
    t2 = wait_eof(s, 5)
    s.close()
    ok = t is not None and 0.25 <= t <= 0.7 and len(msgs) == 1 and t2 is not None and 0.25 <= t2 <= 0.7
    report("d -i 300 idle close", ok,
           "idle closed after %s ms; after a query at 200 ms: answered=%d, closed %s ms later"
           % (None if t is None else int(t * 1000), len(msgs), None if t2 is None else int(t2 * 1000)))
    clean_stop("d", m)


def check_e():
    m = Mock("-G")
    try:
        s = socket.create_connection(("127.0.0.1", m.port), timeout=2)
        s.close()
        refused = False
    except ConnectionRefusedError:
        refused = True
    udp = m.udp(query(1, ptr_name(3))) is not None
    report("e -G connection refused, UDP works", refused and udp, "refused=%s udp=%s" % (refused, udp))
    clean_stop("e", m)


def check_f():
    m = Mock("-t", "2")
    c = []
    for i in range(2):
        s = m.tcp()
        s.sendall(frame(query(i + 1, ptr_name(i))))
        c.append(s)
        read_n(s, 1, 2)
    s3 = m.tcp()
    t = wait_eof(s3, 2)
    s3.close()
    res = []
    for i, s in enumerate(c):
        s.sendall(frame(query(100 + i, ptr_name(9))))
        msgs, _ = read_n(s, 1, 2)
        res.append(len(msgs))
        s.close()
    ok = t is not None and t < 0.5 and res == [1, 1]
    report("f -t 2 third connection closed at once", ok,
           "third closed after %s ms, first two answered again: %s"
           % (None if t is None else int(t * 1000), res))
    clean_stop("f", m)


def check_g():
    if QUICK:
        print("SKIP g (QUICK)")
        return
    m = Mock("-r", "200", "-y")
    rate, secs = 1000, 3.0
    sent = [0]
    got = {"ans": 0, "tc": 0}
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    u.settimeout(0.3)
    stop = threading.Event()

    def rx():
        while True:
            try:
                d = u.recv(4096)
            except socket.timeout:
                if stop.is_set():
                    return
                continue
            if d[2] & 0x02:
                got["tc"] += 1
            else:
                got["ans"] += 1

    th = threading.Thread(target=rx)
    th.start()
    t0 = time.monotonic()
    while True:
        el = time.monotonic() - t0
        if el >= secs:
            break
        while sent[0] < el * rate:
            u.sendto(query(sent[0] & 0xffff, ptr_name(sent[0] % 60000)), ("127.0.0.1", m.port))
            sent[0] += 1
        time.sleep(0.002)
    stop.set()
    th.join()
    u.close()
    per_s = got["ans"] / secs
    total = got["ans"] + got["tc"]
    ok = sent[0] >= 2700 and 150 <= per_s <= 260 and total >= 0.98 * sent[0]
    report("g -r 200 -y UDP burst", ok,
           "sent=%d (%.0f/s) answered=%d (%.0f/s) TC=%d silent=%d"
           % (sent[0], sent[0] / secs, got["ans"], per_s, got["tc"], sent[0] - total))
    # TCP at ~1000 q/s is not limited
    s = m.tcp()
    cnt = [0]

    def txr():
        t0 = time.monotonic()
        i = 0
        while True:
            el = time.monotonic() - t0
            if el >= secs:
                break
            buf = b""
            while i < el * rate:
                buf += frame(query(i & 0xffff, ptr_name(i % 60000)))
                i += 1
            if buf:
                s.sendall(buf)
            time.sleep(0.002)
        cnt[0] = i

    th = threading.Thread(target=txr)
    th.start()
    msgs, _ = read_n(s, 10 ** 9, secs + 0.5)
    th.join()
    more, _ = read_n(s, 10 ** 9, 1.0)
    got_t = len(msgs) + len(more)
    tcs = sum(1 for x in msgs + more if x[2] & 0x02)
    s.close()
    report("g TCP at ~1000 q/s fully answered", cnt[0] >= 2700 and got_t == cnt[0] and tcs == 0,
           "sent=%d answered=%d TC=%d" % (cnt[0], got_t, tcs))
    clean_stop("g", m)


def check_l():
    if QUICK:
        print("SKIP l (QUICK)")
        return
    m = Mock("-r", "200", "-e")
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    cnt = [0]
    stop = threading.Event()
    u.settimeout(0.3)

    def rx():
        while True:
            try:
                u.recv(4096)
                cnt[0] += 1
            except socket.timeout:
                if stop.is_set():
                    return

    th = threading.Thread(target=rx)
    th.start()

    def phase(rate, secs):
        t0 = time.monotonic()
        n = 0
        while True:
            el = time.monotonic() - t0
            if el >= secs:
                return n
            while n < el * rate:
                u.sendto(query(n & 0xffff, ptr_name(n % 60000)), ("127.0.0.1", m.port))
                n += 1
            time.sleep(0.002)

    s1 = phase(1000, 2.0)
    a1 = cnt[0]
    s2 = phase(50, 3.0)
    time.sleep(0.4)
    a2 = cnt[0] - a1
    time.sleep(10.0)		# the debt (about 1100 tokens) is repaid in ~6 s
    c0 = cnt[0]
    s3 = phase(50, 2.0)
    time.sleep(0.4)
    a3 = cnt[0] - c0
    stop.set()
    th.join()
    u.close()
    ok = s1 >= 1800 and a1 <= 100 and a2 <= 10 and s3 >= 90 and a3 >= 0.9 * s3
    report("l -r 200 -e debt after a burst", ok,
           "burst sent=%d answered=%d (only the first tokens); then 50 q/s sent=%d answered=%d (want ~0); "
           "after 10 s idle sent=%d answered=%d" % (s1, a1, s2, a2, s3, a3))
    clean_stop("l", m)


def check_h():
    m = Mock()
    s = m.tcp()
    data = frame(query(4242, ptr_name(3)))
    for b in data:
        s.sendall(bytes([b]))
        time.sleep(0.003)
    msgs, _ = read_n(s, 1, 3)
    # and two queries split at an odd place in one write each
    d2 = frame(query(1, ptr_name(6))) + frame(query(2, ptr_name(9)))
    s.sendall(d2[:7])
    time.sleep(0.05)
    s.sendall(d2[7:])
    m2, _ = read_n(s, 2, 3)
    s.close()
    ok = len(msgs) == 1 and struct.unpack(">H", msgs[0][:2])[0] == 4242 and len(m2) == 2
    report("h byte-by-byte and split queries", ok, "answers=%d then %d" % (len(msgs), len(m2)))
    clean_stop("h", m)


def check_i():
    m = Mock()
    good = m.tcp()
    good.sendall(frame(query(1, ptr_name(3))))
    r1, _ = read_n(good, 1, 2)
    outs = []
    for payload in (b"\xff\xff" + os.urandom(100), b"\x00\x03abc", b"\x00\x00",
                    frame(b"\xff" * 20), frame(b"\x00" * 20)):
        s = m.tcp()
        s.sendall(payload)
        outs.append(wait_eof(s, 3))
        s.close()
    good.sendall(frame(query(2, ptr_name(6))))
    r2, _ = read_n(good, 1, 2)
    good.close()
    ok = len(r1) == 1 and len(r2) == 1 and all(t is not None and t < 1 for t in outs)
    report("i garbage closes only its own connection", ok,
           "closed after (ms) %s; good connection answered before/after: %d/%d"
           % ([None if t is None else int(t * 1000) for t in outs], len(r1), len(r2)))
    clean_stop("i", m)


def check_j():
    m = Mock("-T", "200")
    s = m.tcp()
    t0 = time.monotonic()
    s.sendall(frame(query(1, ptr_name(3))))
    time.sleep(0.02)
    tu = time.monotonic()
    ua = m.udp(query(2, ptr_name(3)))
    udp_ms = (time.monotonic() - tu) * 1000
    msgs, _ = read_n(s, 1, 3)
    tcp_ms = (time.monotonic() - t0) * 1000
    # pipelined: 20 queries all about 200 ms late, together (not 20 x 200 ms)
    t1 = time.monotonic()
    s.sendall(b"".join(frame(query(10 + i, ptr_name(i))) for i in range(20)))
    m20, _ = read_n(s, 20, 3)
    p_ms = (time.monotonic() - t1) * 1000
    s.close()
    ok = (len(msgs) == 1 and ua is not None and udp_ms < 50 and 180 <= tcp_ms <= 400
          and len(m20) == 20 and 180 <= p_ms <= 450)
    report("j -T 200 per-answer TCP delay, UDP immediate", ok,
           "tcp answer after %d ms, udp during the wait %d ms, 20 pipelined all after %d ms"
           % (tcp_ms, udp_ms, p_ms))
    clean_stop("j", m)


def check_k():
    fd, path = tempfile.mkstemp(prefix="mockw")
    os.close(fd)
    m = Mock("-w", path)
    names = ["h%d.lab.test" % i for i in range(20)] + ["Mixed.Case.LAB.test", "www.lab.test"]
    s = m.tcp()
    for i, nm in enumerate(names[:11]):
        s.sendall(frame(query(i + 1, nm, 1)))
    read_n(s, 11, 3)
    s.close()
    for i, nm in enumerate(names[11:]):
        m.udp(query(100 + i, nm, 1))
    rc, err = m.stop()
    with open(path) as f:
        got = f.read().split("\n")
    os.unlink(path)
    # the readiness probe in Mock() queried 1.0.0.10.in-addr.arpa once
    want = sorted(x.lower() for x in names) + ["1.0.0.10.in-addr.arpa"]
    ok = got[-1] == "" and sorted(got[:-1]) == sorted(want)
    report("k -w records every qname (UDP and TCP)", ok,
           "lines=%d expected=%d" % (len(got) - 1, len(want)))
    last = err.strip().splitlines()[-1] if err.strip() else ""
    import re
    mm = re.search(r"tcpconn (\d+) tcp (\d+)$", last)
    report("k stats line", rc == 0 and bool(mm) and mm.group(1) == "1" and mm.group(2) == "11",
           "rc=%s %r" % (rc, last))


for fn in (check_a, check_b, check_c, check_d, check_e, check_f, check_g, check_h,
           check_i, check_j, check_k, check_l):
    try:
        fn()
    except Exception as e:  # a crashed check is a failure, not a hang
        report(fn.__name__, False, "exception %r" % (e,))
for p in mocks:
    if p.poll() is None:
        p.kill()
        p.wait()
print("%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
