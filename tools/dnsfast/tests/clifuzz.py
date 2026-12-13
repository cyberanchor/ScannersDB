#!/usr/bin/env python3
"""clifuzz.py [BIN] [-n N] [--seed S] - command-line validation fuzzer.

An independent table of every option (which commands take it, which values
are valid, which are not, what conflicts with what) drives random command
lines against BIN (default: the ASan+UBSan build) and a local mock:

  valid lines    built only from valid values and compatible options:
                 must not be refused (exit 0 or 2, no usage error)
  invalid lines  a valid line plus exactly one fault (bad value, empty
                 value, option of another command, a value given twice,
                 unknown option, missing value, stray argument, conflict):
                 must exit 1 at once with an error on stderr, print nothing
                 on stdout and create no output file
  hostile argv   huge values, control bytes, invalid UTF-8, 5000 arguments

Every run also fails on a sanitizer report, a signal or a hang. The table
duplicates the rules of src/main.c on purpose: a rule that changes in one
place only shows up as a failure here.
"""
import argparse, json, os, random, re, shutil, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 15431
R = f'127.0.0.1:{PORT}'

RESOLVE, BRUTE, GEN, PTR, WILDCARD, RESOLVERS, CIDR, ASN, BENCH, CPU = (1 << i for i in range(10))
NAMES = RESOLVE | BRUTE | GEN
JOB = NAMES | PTR
DNS = JOB | WILDCARD | RESOLVERS
OUT = DNS | CIDR | ASN
ALL = 0x3ff
CMDS = {'resolve': RESOLVE, 'brute': BRUTE, 'gen': GEN, 'ptr': PTR, 'wildcard': WILDCARD,
        'resolvers': RESOLVERS, 'cidr': CIDR, 'asn': ASN, 'bench': BENCH, 'cpu': CPU}

r = random.Random()


def ints(lo, hi, fast_hi=None):
    """valid: decimal or 0x within [lo, fast_hi or hi]; invalid: the usual tricks."""
    top = fast_hi if fast_hi is not None else hi

    def ok():
        x = r.randint(lo, top)
        return r.choice([str(x), str(x), hex(x), '0' + str(x) if x < 10 ** 6 else str(x)])

    def bad():
        c = [str(hi + 1), '-1', ' 5', '+5', '5x', '1.5', '0x', '0xg', '1e3', 'abc',
             '99999999999999999999999', '5 ', '--5', '٣']
        if lo > 0:
            c.append(str(lo - 1))
        return r.choice(c)
    return ok, bad


def floats(lo, hi, rate=False, fast_lo=None):
    def ok():
        if rate and r.random() < 0.3:
            return '0'
        x = r.uniform(fast_lo if fast_lo is not None else lo, hi)
        return r.choice([f'{x:.3f}', str(int(x)) if x >= 1 else f'{x:.3f}', f'{x:e}'])

    def bad():
        c = ['-1', 'inf', 'nan', '0x10', '1e400', ' 1', '1 ', 'abc', '1,5', str(hi * 10 + 1), '+1']
        if rate:
            c += ['0.5', '0.0001']
        elif lo > 0:
            c.append(str(lo / 10))
        return r.choice(c)
    return ok, bad


def num(v):
    """an ints() value back to a number: decimal (leading zeros allowed) or 0x"""
    return int(v, 16) if v[:2].lower() == '0x' else int(v, 10)


def choice(valid, invalid):
    return (lambda: r.choice(valid)), (lambda: r.choice(invalid))


def lists(items, maxn, invalid_extra):
    def ok():
        return ','.join(r.sample(items, r.randint(1, min(maxn, len(items)))))

    def bad():
        a = r.choice(items)
        return r.choice([a + ',' + a, a + ',', ',' + a, a + ',,' + a] + invalid_extra)
    return ok, bad


TYPES = ['A', 'AAAA', 'mx', 'TXT', 'NS', 'SOA', 'CNAME', 'PTR', 'SRV', 'CAA', 'ANY', 'TYPE99']  # one spelling per type
RCODES = ['NOERROR', 'NODATA', 'NXDOMAIN', 'SERVFAIL', 'REFUSED', 'FORMERR', 'NOTIMP', 'TIMEOUT', 'TCP']

# name: (commands, takes value, (valid(), invalid()) or None, repeatable)
OPTS = {
    'resolver-rate': (DNS, True, floats(0, 1e7, True, 1000), False),
    'auth-rate': (PTR, True, floats(0, 1e7, True, 1000), False),
    'port': (DNS, True, ints(1, 65535), False),
    'auth-port': (PTR, True, ints(1, 65535), False),
    'threads': (DNS, True, ints(1, 16), False),
    'window': (DNS, True, ints(1, 16384), False),
    'tcp-threads': (DNS, True, ints(1, 64, 4), False),
    'servfail-retries': (DNS, True, ints(0, 20), False),
    'min-timeout': (DNS, True, ints(10, 8000, 100), False),
    'max-timeout': (DNS, True, None, False),          # special: >= --timeout
    'rate': (DNS, True, floats(0, 1e8, True, 1000), False),
    'no-edns': (DNS, False, None, False),
    'rcvbuf': (DNS, True, None, False),
    'sndbuf': (DNS, True, None, False),
    'stats': (DNS, True, ints(0, 86400), False),
    'output': (OUT, True, None, False),
    'lost': (JOB, True, None, False),
    'no-lost': (JOB, False, None, False),
    'json': (JOB | WILDCARD | BENCH, False, None, False),
    'resp-only': (NAMES, False, None, False),
    'names-only': (JOB, False, None, False),
    'rcode': (JOB, True, lists(RCODES, 4, ['BOGUS', 'NOERROR,bogus', 'OK']), True),
    'no-recurse': (JOB, False, None, False),
    'all': (JOB, False, None, False),
    'passes': (JOB, True, ints(1, 10, 3), False),
    'pass-factor': (JOB, True, floats(0.01, 1.0), False),
    'ckpt-window': (JOB, True, ints(1 << 16, 1 << 26, 1 << 20), False),
    'force': (OUT, False, None, False),
    'seed': (PTR | CIDR, True, ints(0, 2 ** 64 - 1), False),
    'simd': (ALL, True, choice(['scalar', 'sse2', 'avx2', 'avx512', 'auto'], ['neon', 'AVX2 ', 'avx', 'x']), False),
    'quiet': (ALL, False, None, False),
    'verbose': (ALL, False, None, False),
    'type': (NAMES | WILDCARD, True, lists(TYPES, 4, ['BOGUS', 'OPT', 'AXFR', 'TYPE65536', 'TYPE0', 'A;MX', 'TYPE+1', 'TYPE 1',
                                         'TYPE-18446744073709551615', 'mx,MX']), False),
    'no-auth': (PTR, False, None, False),
    'no-nx-cut': (PTR, False, None, False),
    'nx-audit': (PTR, True, ints(0, 1 << 20), False),
    'no-lame-cut': (PTR, False, None, False),
    'no-tcp-pipeline': (PTR, False, None, False),
    'lame-audit': (PTR, True, ints(0, 1 << 20), False),
    'no-shuffle': (PTR, False, None, False),
    'match': (PTR, True, choice(['^h', '.*', 'host|net', '[a-z]+'], ['(', '[', 'a{2,1}', '*a']), False),
    'no-wildcard': (NAMES, False, None, False),
    'wildcard-probes': (NAMES | WILDCARD, True, ints(1, 64, 8), False),
    'exclude': (PTR | CIDR, True, choice(['10.0.0.1', '10.0.0.4/31'], ['10.0.0.0/33', '300.1.1.1', 'x']), True),
    'split': (CIDR, True, ints(0, 32), False),
    'nx-zone': (RESOLVERS, True, choice(['nx.test', 'nx.test,invalid'], [',', 'a,,b', 'a,a', 'x,y,z', 'bad..name']), False),
    'check': (RESOLVERS, True, choice(['one.one.one.one'], [',', 'a,,b', 'a,a', 'a,b,c,d,e,f,g,h,i', 'bad..name']), False),
    'report': (RESOLVERS, True, None, False),
    'aggregate': (ASN | CIDR, False, None, False),
    'count': (CIDR, False, None, False),
    'expand': (CIDR, False, None, False),
    'shuffle': (CIDR, False, None, False),
    'trace': (DNS, True, None, False),
    'stats-file': (DNS, True, None, False),
    'events': (DNS, True, None, False),
    'events-sample': (DNS, True, ints(1, 2 ** 32 - 1, 1000), False),
    'profile': (DNS, False, None, False),
    'trace-events': (DNS, True, ints(1024, 2 ** 28, 1 << 16), False),
    'sources': (ASN, True, None, False),
    'merge': (ASN, True, None, False),
    'net-timeout': (ASN, True, None, False),
    'wildcard-zones': (RESOLVE, True, None, False),
    'list': (RESOLVE | WILDCARD | RESOLVERS, True, None, False),
    'domain': (BRUTE, True, None, True),
    'wordlist': (BRUTE, True, None, False),
    'format': (GEN, True, None, False),
    'start': (GEN, True, None, False),
    'end': (GEN | BENCH, True, None, False),
    'input': (PTR | CIDR, True, None, True),
}
# pairs that exclude each other (or need each other)
CONFLICTS = [('aggregate', 'count'), ('aggregate', 'expand'), ('aggregate', 'shuffle'), ('aggregate', 'split'),
             ('count', 'expand'), ('count', 'shuffle'), ('count', 'split'), ('expand', 'shuffle'),
             ('expand', 'split'), ('shuffle', 'split'), ('no-lost', 'lost'), ('json', 'names-only'),
             ('json', 'resp-only'), ('names-only', 'resp-only'), ('names-only', 'all'), ('all', 'rcode'),
             ('quiet', 'verbose'), ('quiet', 'stats'), ('no-auth', 'auth-port'), ('no-auth', 'auth-rate'),
             ('no-wildcard', 'wildcard-zones'), ('no-wildcard', 'wildcard-probes'), ('seed', 'no-shuffle'),
             ('resp-only', 'rcode'), ('resp-only', 'all'), ('no-auth', 'no-nx-cut'), ('no-auth', 'nx-audit'),
             ('no-nx-cut', 'nx-audit'), ('no-auth', 'no-lame-cut'), ('no-auth', 'lame-audit'),
             ('no-lame-cut', 'lame-audit'), ('no-auth', 'no-tcp-pipeline')]
TRACE_ONLY = {'trace', 'profile', 'trace-events'}


class Env:
    def __init__(self, binary, traced):
        self.bin, self.traced = binary, traced
        self.d = tempfile.mkdtemp(prefix='dnsfast-cli.', dir=os.environ.get('TMPDIR'))
        w = lambda n, t: open(os.path.join(self.d, n), 'w').write(t)
        w('names.txt', ''.join(f'h{i:05d}.lab.test\n' for i in range(12)))
        w('words.txt', 'www\nmail\nh1\nh2\nfoo\n')
        w('zones.txt', 'lab.test\nwild.test\n')
        w('ranges.txt', '10.0.0.0/30\n10.0.1.0/31\n')
        w('res.txt', R + '\n')
        self.mock = subprocess.Popen([os.path.join(HERE, 'mockdns'), '-p', str(PORT), '-H', '3'],
                                     stderr=subprocess.DEVNULL)
        time.sleep(0.3)
        self.n = 0

    def path(self, n):
        return os.path.join(self.d, n)

    def fresh(self, stem):
        self.n += 1
        return self.path(f'{stem}{self.n}')

    def close(self):
        self.mock.send_signal(signal.SIGINT)
        self.mock.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def base(env, cmd):
    """A valid minimal line per command; fixed options the fuzzer must not repeat."""
    fast = ['-r', R, '--timeout', '100', '--retries', '1']
    fixed = {'resolvers', 'timeout', 'retries'}
    if cmd == 'resolve':
        return [cmd, '-l', env.path('names.txt')] + fast, fixed | {'list'}
    if cmd == 'brute':
        return [cmd, '-w', env.path('words.txt'), '-d', 'lab.test'] + fast, fixed | {'wordlist', 'domain'}
    if cmd == 'gen':
        s = r.randint(0, 2 ** 40)
        return [cmd, '-f', 'h%05x.lab.test', '-s', str(s), '-e', str(s + r.randint(1, 30))] + fast, \
            fixed | {'format', 'start', 'end'}
    if cmd == 'ptr':
        return [cmd, '10.0.0.0/29'] + fast, fixed
    if cmd == 'wildcard':
        return [cmd, 'lab.test', 'wild.test'] + fast, fixed
    if cmd == 'resolvers':
        return [cmd, R, '--baseline', R] + fast, fixed | {'baseline'}
    if cmd == 'cidr':
        return [cmd, '10.0.0.0/29', '-i', env.path('ranges.txt')], set()
    if cmd == 'cpu':
        return [cmd], set()
    if cmd == 'asn':     # only ever run with a fault: valid lines would go to the internet
        return [cmd, 'AS1', '--sources', 'bogus-offline'], {'sources'}
    raise ValueError(cmd)


def valid_value(env, name, have):
    spec = OPTS[name][2]
    if spec:
        return spec[0]()
    if name == 'max-timeout':
        return str(r.randint(100, 8000))
    if name in ('rcvbuf', 'sndbuf'):
        return r.choice(['0', '4096', str(r.randint(4096, 1 << 24)), str(1 << 30)])
    if name in ('output', 'lost', 'report', 'trace', 'stats-file', 'events'):
        return env.fresh(name)
    if name == 'wildcard-zones':
        return env.path('zones.txt')
    raise KeyError(name)


def invalid_value(env, name):
    spec = OPTS[name][2]
    if spec and spec[1]:
        try:
            return spec[1]()
        except IndexError:
            return None
    if name == 'max-timeout':
        return r.choice(['9', '8001', '-1', '50'])      # 50 < --timeout 100
    if name in ('rcvbuf', 'sndbuf'):
        return r.choice(['1', '4095', str((1 << 30) + 1), '-1', 'x'])
    if name in ('output', 'lost', 'report', 'trace', 'stats-file', 'events'):
        return '/nonexistent-dir/x'
    if name == 'wildcard-zones':
        return env.path('no-such-file')
    if name == 'min-timeout':
        return '200'                                     # > --timeout 100
    return None


def applicable(cmd):
    m = CMDS[cmd]
    return [n for n, v in OPTS.items() if v[0] & m]


def compatible(name, chosen):
    for a, b in CONFLICTS:
        if (name == a and b in chosen) or (name == b and a in chosen):
            return False
    return True


def build_valid(env, cmd, fixed, k):
    line, chosen = [], set()
    pool = [n for n in applicable(cmd) if n not in fixed and (env.traced or n not in TRACE_ONLY)
            and n not in ('resume', 'list', 'domain', 'wordlist', 'format', 'start', 'end', 'input',
                          'sources', 'merge', 'net-timeout', 'json' if cmd == 'resolvers' else '')]
    for name in r.sample(pool, min(k, len(pool))):
        if name in chosen or not compatible(name, chosen):
            continue
        if name == 'seed' and cmd == 'cidr':
            if not compatible('shuffle', chosen):
                continue
            chosen.add('shuffle')
            line.append('--shuffle')
        if name == 'shuffle' and 'seed' in chosen:
            continue
        if name == 'trace-events' and not ({'trace', 'profile'} & chosen):
            if not compatible('profile', chosen):
                continue
            chosen.add('profile')
            line.append('--profile')
        if name == 'events-sample' and 'events' not in chosen:   # needs --events
            chosen.add('events')
            line += ['--events', env.fresh('events')]
        if name == 'stats' and 'quiet' in chosen:
            continue
        if cmd == 'ptr' and {name} | chosen >= {'names-only', 'rcode'}:   # ptr: they exclude each other
            continue
        if name == 'passes' and 'pass-factor' in chosen:
            continue
        if name == 'force' and 'output' not in chosen:      # --force needs -o
            chosen.add('output')
            line += ['--output', env.fresh('output')]
        if name == 'pass-factor' and 'passes' in chosen and \
                num(line[line.index('--passes') + 1]) < 2:   # an earlier --passes 1
            continue
        if name == 'pass-factor' and 'passes' not in chosen:  # needs >= 2 passes
            chosen.add('passes')
            line += ['--passes', '2']
        if name == 'wildcard-probes' and cmd == 'resolve' and 'wildcard-zones' not in chosen:
            if not compatible('wildcard-zones', chosen):
                continue
            chosen.add('wildcard-zones')
            line += ['--wildcard-zones', env.path('zones.txt')]
        chosen.add(name)
        line.append('--' + name)
        if OPTS[name][1]:
            line.append(valid_value(env, name, chosen))
    if cmd == 'resolvers' and 'json' in chosen:
        pass
    return line, chosen


FAULTS = ['value', 'empty', 'other-command', 'twice', 'unknown', 'missing', 'stray', 'conflict',
          'format', 'collision']
BAD_FORMATS = ['%2147483648x.lab.test', '%4294967295x.lab.test', '%4294967296x.lab.test', '%' + '9' * 21 + 'x.t',
               '%0300x.lab.test', '%x%x.lab.test', 'nohex.lab.test', 'a' * 200 + '%d' + 'b' * 60, 'a..b%x',
               '%q.lab.test', '%', '--x%x']


def inject(env, cmd, line, chosen, fixed):
    """Add one fault; return (line, description) or None if this fault does not fit."""
    kind = r.choice(FAULTS)
    app = [n for n in applicable(cmd) if (env.traced or n not in TRACE_ONLY)]
    if kind == 'value':
        cand = [n for n in app if OPTS[n][1] and n not in chosen and n not in fixed]
        r.shuffle(cand)
        for n in cand:
            v = invalid_value(env, n)
            if v is not None:
                return line + ['--' + n, v], f'invalid value --{n} {v!r}'
        return None
    if kind == 'empty':
        cand = [n for n in app if OPTS[n][1] and n not in chosen and n not in fixed]
        if not cand:
            return None
        n = r.choice(cand)
        return line + ['--' + n, ''], f'empty --{n}'
    if kind == 'other-command':
        m = CMDS[cmd]
        cand = [n for n, v in OPTS.items() if not v[0] & m and (env.traced or n not in TRACE_ONLY)]
        n = r.choice(cand)
        extra = ['--' + n] + ([valid_value(env, n, set()) if OPTS[n][2] or n in (
            'max-timeout', 'rcvbuf', 'sndbuf', 'output', 'lost', 'report', 'trace', 'stats-file', 'events', 'wildcard-zones') else 'x']
            if OPTS[n][1] else [])
        return line + extra, f'--{n} on {cmd}'
    if kind == 'twice':
        cand = [n for n in chosen if OPTS[n][1] and not OPTS[n][3]]
        if not cand:
            return None
        n = r.choice(cand)
        return line + ['--' + n, valid_value(env, n, chosen)], f'--{n} twice'
    if kind == 'unknown':
        u = r.choice(['--bogus', '-Z', '--resolver', '--re', '--no', '--timeout-ms', '---output', '-', '--=x'])
        if u == '-':      # a lone '-' is an argument (stdin), not an option
            return None
        return line + [u], f'unknown option {u}'
    if kind == 'missing':
        cand = [n for n in app if OPTS[n][1] and n not in chosen and n not in fixed]
        if not cand:
            return None
        n = r.choice(cand)
        return line + ['--' + n], f'missing value for --{n}'
    if kind == 'stray':
        if cmd in ('brute', 'gen', 'cpu'):
            return line + ['stray'], 'stray argument'
        if cmd in ('resolve', 'resolvers'):
            return line + ['stray1', 'stray2'], 'two stray arguments'
        if cmd == 'ptr':
            return line + ['10.0.0.0/33'], 'bad range argument'
        if cmd == 'cidr':
            return None      # dirty range files are allowed (warning), by design
        return None
    if kind == 'format':
        if cmd != 'gen':
            return None
        i = line.index('-f')
        return line[:i + 1] + [r.choice(BAD_FORMATS)] + line[i + 2:], 'bad -f pattern'
    if kind == 'collision':
        src = {'resolve': 'names.txt', 'brute': 'words.txt', 'cidr': 'ranges.txt'}.get(cmd)
        if not src or 'output' in chosen or 'force' in chosen:
            return None
        how = r.choice(['same', 'link', 'symlink', 'dot'])
        p = env.path(src)
        if how == 'link':
            q = env.fresh('hard')
            os.link(p, q)
        elif how == 'symlink':
            q = env.fresh('sym')
            os.symlink(p, q)
        elif how == 'dot':
            q = os.path.join(env.d, '.', src)
        else:
            q = p
        return line + ['--output', q] + (['--force'] if cmd != 'cidr' else []), f'-o is the input ({how})'
    if kind == 'conflict':
        cand = [(a, b) for a, b in CONFLICTS if OPTS[a][0] & CMDS[cmd] and OPTS[b][0] & CMDS[cmd]
                and a not in fixed and b not in fixed]
        if not cand:
            return None
        a, b = r.choice(cand)
        add = []
        for n in (a, b):
            if n in chosen:
                continue
            add.append('--' + n)
            if OPTS[n][1]:
                add.append(valid_value(env, n, chosen))
        return line + add, f'--{a} with --{b}'
    return None


SAN = re.compile(r'AddressSanitizer|UndefinedBehaviorSanitizer|runtime error|LeakSanitizer|invariant failed|DBG_ASSERT')


def run(env, argv, timeout=30, stdin=None):
    t = time.monotonic()
    try:
        p = subprocess.run([env.bin] + argv, capture_output=True, timeout=timeout,
                           stdin=stdin if stdin is not None else subprocess.DEVNULL, cwd=env.d)
        rc, out, err = p.returncode, p.stdout, p.stderr.decode('utf-8', 'replace')
    except subprocess.TimeoutExpired as e:
        rc, out, err = 'hang', e.stdout or b'', (e.stderr or b'').decode('utf-8', 'replace')
    return rc, out, err, time.monotonic() - t


def show(argv):
    s = ' '.join(repr(a) if (not a or re.search(r'[\s\'"\\]', a) or not a.isprintable()) else a for a in argv)
    return s if len(s) < 300 else s[:300] + '...'


def main():
    # LeakSanitizer cannot run on this VM (no ptrace): leaks are Valgrind's job
    os.environ.setdefault('ASAN_OPTIONS', 'detect_leaks=0:abort_on_error=1:strict_string_checks=1')
    os.environ.setdefault('UBSAN_OPTIONS', 'print_stacktrace=1:halt_on_error=1')
    ap = argparse.ArgumentParser()
    ap.add_argument('bin', nargs='?', default=os.path.join(HERE, '..', 'build-trace', 'dnsfast'))
    ap.add_argument('-n', type=int, default=400)
    ap.add_argument('--seed', type=int, default=None)
    a = ap.parse_args()
    seed = a.seed if a.seed is not None else int.from_bytes(os.urandom(4), 'little')
    r.seed(seed)
    binary = os.path.abspath(a.bin)
    ver = subprocess.run([binary, 'version'], capture_output=True, text=True).stdout
    env = Env(binary, 'tracing yes' in ver)
    cpu = subprocess.run([binary, 'cpu'], capture_output=True, text=True).stdout
    tiers = next((ln.split()[1:] for ln in cpu.splitlines() if ln.startswith('tiers:')), ['scalar'])
    known = ['scalar', 'sse2', 'avx2', 'avx512']
    OPTS['simd'] = OPTS['simd'][:2] + (choice(
        [t for t in known if t in tiers] + ['auto'],
        ['neon', 'AVX2 ', 'avx', 'x'] + [t for t in known if t not in tiers]),) + OPTS['simd'][3:]
    print(f'clifuzz: seed {seed}, {a.n} lines, {binary} ({ver.strip()[:60]})')
    fails, stats = 0, {'valid': 0, 'invalid': 0, 'hostile': 0}

    def fail(kind, why, argv, rc, err):
        nonlocal fails
        fails += 1
        print(f'  FAIL {kind}: {why} (rc {rc})\n    {show(argv)}')
        for ln in err.strip().splitlines()[-4:]:
            print('    | ' + ln[:200])

    try:
        for i in range(a.n):
            cmd = r.choice([c for c in CMDS if c not in ('bench', 'asn')])  # asn would go online
            line, fixed = base(env, cmd)
            extra, chosen = build_valid(env, cmd, fixed, r.randint(0, 6))
            if cmd != 'asn' and r.random() < 0.45:
                argv = line + extra
                rc, out, err, dt = run(env, argv)
                stats['valid'] += 1
                if rc == 'hang' or SAN.search(err) or (isinstance(rc, int) and rc not in (0, 2)):
                    fail('valid line refused or broken', 'sanitizer' if SAN.search(err) else f'exit {rc}', argv, rc, err)
                elif '--json' in argv and cmd != 'cidr':
                    try:
                        for ln in out.decode().splitlines():
                            json.loads(ln)
                    except (ValueError, UnicodeDecodeError) as e:
                        fail('valid line', f'invalid JSON: {e}', argv, rc, err)
                continue
            got = inject(env, cmd, line + extra, chosen, fixed)
            if not got:
                continue
            argv, why = got
            outs = [argv[j + 1] for j, x in enumerate(argv[:-1]) if x in ('--output', '-o')]
            rc, out, err, dt = run(env, argv)
            stats['invalid'] += 1
            problems = []
            if rc != 1:
                problems.append(f'exit {rc}, want 1')
            if SAN.search(err):
                problems.append('sanitizer')
            if not err.strip():
                problems.append('no error message')
            if out.strip():
                problems.append('printed results')
            if dt > 5:
                problems.append(f'took {dt:.1f} s (validation should be instant)')
            for o in outs:
                if why.startswith('-o is the input'):
                    continue          # that output is the (non-empty) input itself
                if o.startswith(env.d) and os.path.exists(o) and os.path.getsize(o):
                    problems.append(f'wrote {os.path.basename(o)}')
            if problems:
                fail(f'fault not refused [{why}]', ', '.join(problems), argv, rc, err)

        # hostile argv: must not crash, hang or trip a sanitizer
        big = 'A' * 100000   # one argument may be at most 128 KiB (MAX_ARG_STRLEN)
        ctrl = ''.join(chr(c) for c in range(1, 32))
        bad_utf8 = os.fsdecode(b'\xff\xfe\xc3(\xed\xa0\x80')
        hostile = [
            ['resolve', '-l', big], ['brute', '-w', env.path('words.txt'), '-d', big, '-r', R],
            ['gen', '-f', big + '%x', '-e', '5', '-r', R], ['gen', '-f', ctrl + '%x.lab.test', '-e', '2', '-r', R],
            ['ptr', big], ['cidr', big], ['cidr', ctrl], ['resolve', '-l', env.path('names.txt'), '-r', big],
            ['resolve', '-l', env.path('names.txt'), '-T', ','.join(['A'] * 5000)],
            ['resolve', '-l', env.path('names.txt'), '-T', big], ['ptr', '--match', big, '10.0.0.0/30', '-r', R],
            ['wildcard', bad_utf8, '-r', R, '--timeout', '100'], ['brute', '-w', env.path('words.txt'), '-d', bad_utf8, '-r', R],
            ['resolve', '-l', env.path('names.txt'), '-o', ctrl], ['cidr'] + ['10.0.0.0/32'] * 5000,
            ['ptr'] + [f'10.{i // 256}.{i % 256}.0/32' for i in range(5000)] + ['-r', R, '--no-auth', '--timeout', '100'],
            ['resolve', '-l', '-', '-r', R, '--timeout', '100'], ['resolve', '--', env.path('names.txt')],
            ['--', 'resolve'], ['resolve', '-l'], ['-l', 'x'], ['help', big], ['bogus' * 1000],
            ['resolve', '-l', env.path('names.txt'), '--rcode', ','.join(RCODES), '-r', R, '--timeout', '100'],
            ['gen', '-f', 'h%016x.lab.test', '-s', str(2 ** 64 - 3), '-e', str(2 ** 64 - 1), '-r', R, '--timeout', '100'],
            ['gen', '-f', '%x' * 2, '-e', '2'], ['gen', '-f', '%0300x.lab.test', '-e', '2', '-r', R],
            ['asn', big], ['asn', 'AS' + '9' * 30, '--sources', 'bogus'], ['cidr', '0.0.0.0/0', '--split', '32', '--count'],
        ]
        for argv in hostile:
            rc, out, err, dt = run(env, argv, timeout=60, stdin=open(env.path('names.txt'), 'rb'))
            stats['hostile'] += 1
            if rc == 'hang' or SAN.search(err) or (isinstance(rc, int) and rc not in (0, 1, 2)):
                fail('hostile argv', 'sanitizer' if SAN.search(err) else f'exit {rc}', argv, rc, err)
    finally:
        env.close()
    print(f'clifuzz: {stats["valid"]} valid, {stats["invalid"]} faulty, {stats["hostile"]} hostile lines; '
          f'{fails} failures (seed {seed})')
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
