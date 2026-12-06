#!/usr/bin/env python3
"""livecmp.py OUT | --cidr DNSFAST MAPCIDR

Compare the raw outputs that live.sh wrote to OUT. Every tool's output is
reduced to one normal form, key -> (rcode, set of rdata), and compared with
the consensus. A key on which the tools disagree is asked again with dig
through the same resolver, and dig decides. rdata is reduced to what every
tool prints: dnsx drops MX/SRV priorities and the SOA timers, so those are
compared by target name only.
"""
import ipaddress, json, os, random, re, subprocess, sys, time
from collections import Counter, defaultdict

RES = '1.1.1.1'
TOOLS_ORDER = ['dnsfast', 'dnsfast_ra', 'massdns', 'dnsx', 'ptrsweep', 'ptrsweep_auth', 'hexsweep']


def nn(s):
    return s.strip().lower().rstrip('.')


def unq(s):
    """Presentation-format character strings -> joined raw text."""
    s = s.strip()
    if not s.startswith('"'):
        return s
    out, i, cur, inq = [], 0, [], False
    while i < len(s):
        c = s[i]
        if c == '"':
            inq = not inq
        elif c == '\\' and i + 1 < len(s):
            if s[i + 1:i + 4].isdigit():
                cur.append(chr(int(s[i + 1:i + 4])))
                i += 3
            else:
                cur.append(s[i + 1])
                i += 1
        elif inq:
            cur.append(c)
        i += 1
    out.append(''.join(cur))
    return ''.join(out)


def norm_rd(t, v):
    """One rdata in the form every tool can produce."""
    if isinstance(v, dict):               # dnsx SOA object
        return nn(v.get('ns', '')) + ' ' + nn(v.get('mailbox', ''))
    if t in ('TXT', 'CAA'):           # spaces inside TXT are data
        p = v.split(None, 2) if t == 'CAA' else None
        if p and len(p) == 3 and p[0].isdigit():
            return unq(p[2])
        return unq(v) if v.startswith('"') else v
    v = v.strip()
    if t in ('A',):
        return v
    if t == 'AAAA':
        try:
            return ipaddress.ip_address(v).compressed
        except ValueError:
            return v
    if t in ('CNAME', 'NS', 'PTR'):
        return nn(v)
    if t in ('MX', 'SRV'):
        return nn(v.split()[-1]) if v.split() else ''
    if t == 'SOA':
        p = v.split()
        return ' '.join(nn(x) for x in p[:2])
    if t == 'TXT':
        return unq(v) if v.startswith('"') else v
    if t == 'CAA':
        p = v.split(None, 2)
        return unq(p[2]) if len(p) == 3 and p[0].isdigit() else unq(v)
    return v


def load_jsonl(path):
    out = []
    try:
        with open(path, errors='replace') as f:
            for ln in f:
                ln = ln.strip()
                if ln.startswith('{'):
                    try:
                        out.append(json.loads(ln))
                    except ValueError:
                        out.append({'_bad': ln})
    except FileNotFoundError:
        pass
    return out


def rc_norm(r):
    r = (r or '').upper()
    return 'NOERROR' if r == 'NODATA' else r


# ---------------------------------------------------------------- parsers
def p_dnsfast(path, chain):
    res = {}
    for j in load_jsonl(path):
        if '_bad' in j:
            res[('_bad', len(res))] = ('BADJSON', frozenset())
            continue
        h, t = nn(j['host']), j.get('type', 'A')
        rd = set(norm_rd(t, x) for x in j.get(t.lower(), []))
        if t == 'CNAME':
            rd = set(norm_rd('CNAME', x) for x in j.get('cname', [])[:1])
        elif chain:
            rd |= set('CNAME:' + nn(x) for x in j.get('cname', []))
        res[(h, t)] = (rc_norm(j.get('status_code')), frozenset(rd))
    return res


def p_massdns(path, chain):
    res = {}
    for j in load_jsonl(path):
        if '_bad' in j:
            continue
        h, t = nn(j.get('name', '')), j.get('type', 'A')
        err = j.get('error')
        st = j.get('status') or ('SERVFAIL' if err == 'MAXRETRIES' else 'TIMEOUT')
        rd = set()
        for a in (j.get('data') or {}).get('answers', []) or []:
            if a['type'] == t and (t != 'CNAME' or nn(a['name']) == h):
                rd.add(norm_rd(t, a['data']))
            elif a['type'] == 'CNAME' and chain:
                rd.add('CNAME:' + nn(a['data']))
        res[(h, t)] = (rc_norm(st), frozenset(rd))
    return res


def p_dnsx(path, types, chain, rcfile=None):
    res, rcs = {}, {}
    if rcfile and os.path.exists(rcfile):
        for ln in open(rcfile):
            m = re.match(r'(\S+) \[(\w+)\]', ln)
            if m:
                rcs[nn(m.group(1))] = m.group(2)
    seen = set()
    for j in load_jsonl(path):
        h = nn(j.get('host', ''))
        seen.add(h)
        for t in types:
            if t == 'CNAME':
                rd = set(nn(x) for x in j.get('cname', [])[:1])
            else:
                rd = set(norm_rd(t, x) for x in j.get(t.lower(), []) or [])
                if chain and rd:
                    rd |= set('CNAME:' + nn(x) for x in j.get('cname', []))
            rc = rc_norm(j.get('status_code') or rcs.get(h) or 'NOERROR')
            res[(h, t)] = (rc, frozenset(rd))
    for h, rc in rcs.items():
        for t in types:
            if (h, t) not in res:
                res[(h, t)] = (rc_norm(rc), frozenset())
    return res


def dig(name, t):
    """Ask the resolver directly; dig output is presentation format."""
    try:
        o = subprocess.run(['dig', '+tries=3', '+time=3', '+noall', '+answer', '+comments',
                            '@' + RES, name, t], capture_output=True, text=True, timeout=30).stdout
    except subprocess.TimeoutExpired:
        return ('TIMEOUT', frozenset())
    m = re.search(r'status: (\w+)', o)
    rc = m.group(1) if m else 'TIMEOUT'
    rd = set()
    for ln in o.splitlines():
        if ln.startswith(';') or not ln.strip():
            continue
        p = ln.split(None, 4)
        if len(p) == 5 and p[3] == t and (t != 'CNAME' or nn(p[0]) == nn(name)):
            rd.add(norm_rd(t, p[4]))
        elif len(p) == 5 and p[3] == 'CNAME':
            rd.add('CNAME:' + nn(p[4]))
    return (rc_norm(rc), frozenset(rd))


def times(out, name):
    try:
        e, u, s, m = open(os.path.join(out, f't_{name}.txt')).read().split()
        return f'{float(e):6.2f}s wall {float(u) + float(s):5.2f}s cpu {int(m) // 1024:4d} MB'
    except (OSError, ValueError):
        return ''


# ----------------------------------------------------------- comparisons
def compare(title, out, tag, tools, keys, chain, check_rcode, rd_strict_types):
    """tools: name -> {key: (rc, set)}; prints a table, returns disputes."""
    print(f'\n== {title}: {len(keys)} queries')
    disputes, truth = {}, {}
    for k in keys:
        vals = {n: r.get(k) for n, r in tools.items()}
        present = [v for v in vals.values() if v is not None]
        rcs = Counter(v[0] for v in present) if check_rcode else Counter()
        nonempty = Counter(bool(v[1]) for v in present)
        same = len(rcs) <= 1 and len(nonempty) <= 1 and len(present) == len(vals)
        if same:
            truth[k] = present[0] if present else ('TIMEOUT', frozenset())
        else:
            disputes[k] = vals
    # dig decides every dispute (rcode or found/not-found)
    for k in disputes:
        truth[k] = dig(*k)
        time.sleep(0.02)
    # rdata reference: the set at least two tools agree on (CDN answers
    # rotate, so a key without such a majority is left out of rdata=)
    ref = {}
    for k in keys:
        c = Counter(v[1] for v in (r.get(k) for r in tools.values()) if v is not None and v[1])
        if c and c.most_common(1)[0][1] >= 2:
            ref[k] = c.most_common(1)[0][0]
    hdr = f'  {"tool":14s} {"answered":>8s} {"found":>6s} {"missed":>6s} {"extra":>6s} {"rcode≠":>6s} {"rdata=":>7s}  time'
    print(hdr)
    for n in sorted(tools, key=lambda x: TOOLS_ORDER.index(x) if x in TOOLS_ORDER else 99):
        r = tools[n]
        ans = found = missed = extra = rcbad = rdeq = rdcmp = 0
        for k in keys:
            v, tr = r.get(k), truth[k]
            if v is not None and v[0] not in ('TIMEOUT', ''):
                ans += 1
            have = v is not None and bool(v[1])
            want = bool(tr[1])
            found += have and want
            missed += want and not have
            extra += have and not want
            if check_rcode and v is not None and tr[0] != 'TIMEOUT' and v[0] != tr[0]:
                rcbad += 1
            if have and k in ref and (rd_strict_types is None or k[1] in rd_strict_types):
                rdcmp += 1
                rdeq += v[1] == ref[k]
        print(f'  {n:14s} {ans:8d} {found:6d} {missed:6d} {extra:6d} {rcbad if check_rcode else "-":>6} '
              f'{rdeq:>4d}/{rdcmp:<4d} {times(out, tag + "_" + n)}')
    shown = 0
    for k, vals in sorted(disputes.items()):
        tr = truth[k]
        wrong = [n for n, v in vals.items() if v is None or bool(v[1]) != bool(tr[1])
                 or (check_rcode and tr[0] != 'TIMEOUT' and v[0] != tr[0])]
        if not wrong:
            continue
        if shown < 25:
            desc = ', '.join(f'{n}={"-" if v is None else v[0] + ("+" if v[1] else "")}' for n, v in vals.items())
            print(f'    {k[0]} {k[1]}: dig={tr[0]}{"+" if tr[1] else ""}; {desc}')
        shown += 1
    if shown > 25:
        print(f'    ... {shown - 25} more')
    return truth, ref


def l0(out):
    print('\n== L0 cold cache: 300 never-asked names per tool (all NXDOMAIN)')
    rows = {'dnsfast': Counter(v[0] for v in p_dnsfast(f'{out}/L0_dnsfast.json', True).values()),
            'massdns': Counter(v[0] for v in p_massdns(f'{out}/L0_massdns.json', True).values())}
    c = Counter()
    for ln in open(f'{out}/L0_dnsx.rc'):
        m = re.match(r'(\S+) \[(\w+)\]', ln)
        if m:
            c[m.group(2)] += 1
    rows['dnsx'] = c
    for n in ('dnsfast', 'massdns', 'dnsx'):
        c = rows[n]
        miss = 300 - sum(c.values())
        print(f'  {n:10s} NXDOMAIN {c["NXDOMAIN"]:3d}  other {dict((k, v) for k, v in c.items() if k != "NXDOMAIN")}'
              f'  no answer {miss:3d}  {times(out, "L0_" + n)}')


def l1(out):
    keys_names = [nn(x) for x in open(os.path.join(os.path.dirname(__file__), 'live/domains.txt')) if x.strip()]
    keys = [(h, 'A') for h in keys_names]
    tools = {'dnsfast': p_dnsfast(f'{out}/L1_dnsfast.json', True),
             'massdns': p_massdns(f'{out}/L1_massdns.json', True),
             'dnsx': p_dnsx(f'{out}/L1_dnsx.json', ['A'], True, f'{out}/L1_dnsx.rc')}
    _ = compare('L1 resolve A (rcode + A set + CNAME chain)', out, 'L1', tools, keys, True, True, ['A'])


def l2(out):
    types = 'AAAA CNAME MX NS TXT SOA CAA SRV'.split()
    names = [nn(x) for x in open(os.path.join(os.path.dirname(__file__), 'live/domains.txt')) if x.strip()]
    keys = [(h, t) for h in names for t in types]
    tools = {'dnsfast': p_dnsfast(f'{out}/L2_dnsfast.json', False),
             'massdns': p_massdns(f'{out}/L2_massdns.json', False),
             'dnsx': p_dnsx(f'{out}/L2_dnsx.json', types, False)}
    # dnsx prints only names with records: no line = no records
    tools['dnsx'] = {k: tools['dnsx'].get(k, ('NOERROR', frozenset())) for k in keys}
    truth, ref = compare('L2 resolve ' + ','.join(types) + ' (record sets; dnsx has no rcode per type)',
                    out, 'L2', tools, keys, False, False, None)
    per = defaultdict(Counter)
    for n, r in tools.items():
        for k in keys:
            v, tr = r.get(k), truth[k]
            if tr[1]:
                per[k[1]][n + '_found'] += bool(v and v[1])
                per[k[1]][n + '_eq'] += bool(v and k in ref and v[1] == ref[k])
                per[k[1]]['ref'] += n == 'dnsfast' and k in ref
                per[k[1]]['want'] += 0
        for k in keys:
            pass
    print('  per type: want / found (rdata = majority set; of N keys with a majority) for dnsfast, massdns, dnsx')
    for t in types:
        want = sum(1 for k in keys if k[1] == t and truth[k][1])
        cols = '  '.join(f'{per[t][n + "_found"]:3d} ({per[t][n + "_eq"]:3d})' for n in ('dnsfast', 'massdns', 'dnsx'))
        print(f'    {t:5s} {want:4d}  {cols}   N={per[t]["ref"]}')


def ip_of_arpa(n):
    p = nn(n).split('.')
    return '.'.join(reversed(p[:4]))


def l3(out):
    ips = [x.strip() for x in open(f'{out}/L3_ips.txt') if x.strip()]
    keys = [(ip, 'PTR') for ip in ips]

    def text(path):
        r = {}
        try:
            for ln in open(path):
                p = ln.split()
                if len(p) >= 2 and re.match(r'^\d+\.\d+\.\d+\.\d+$', p[0]):
                    r.setdefault((p[0], 'PTR'), ('NOERROR', set()))[1].add(nn(p[1]))
        except FileNotFoundError:
            pass
        return {k: (v[0], frozenset(v[1])) for k, v in r.items()}

    tools = {'dnsfast': text(f'{out}/L3_dnsfast.txt'), 'dnsfast_ra': text(f'{out}/L3_dnsfast_ra.txt'),
             'ptrsweep': text(f'{out}/L3_ptrsweep.txt'), 'ptrsweep_auth': text(f'{out}/L3_ptrsweep_auth.txt')}
    x = {}
    for j in load_jsonl(f'{out}/L3_dnsx.json'):
        if j.get('ptr'):
            x[(j['host'], 'PTR')] = ('NOERROR', frozenset(nn(p) for p in j['ptr']))
    tools['dnsx'] = x
    m = {}
    for k, v in p_massdns(f'{out}/L3_massdns.json', False).items():
        if v[1]:
            m[(ip_of_arpa(k[0]), 'PTR')] = v
    tools['massdns'] = m
    # found / not found only: tools that print hits only have no rcode
    full = {n: {k: r.get(k, ('NXDOMAIN', frozenset())) for k in keys} for n, r in tools.items()}

    def digx(ip, _t):
        return dig('.'.join(reversed(ip.split('.'))) + '.in-addr.arpa', 'PTR')
    global dig
    d0, dig = dig, digx
    try:
        compare('L3 PTR sweep of ' + ' '.join(open(f'{out}/L3_cidr.txt').read().split()),
                out, 'L3', full, keys, False, False, ['PTR'])
    finally:
        dig = d0


def l4(out):
    wild = defaultdict(set)
    for ln in open(f'{out}/L4_wild.txt'):
        z, v = ln.split()
        wild[z].add(nn(v))
    zones = open(f'{out}/L4_zones.txt').read().split()
    names = [nn(x) for x in open(f'{out}/L4_names.txt') if x.strip()]

    def zone(h):
        return next(z for z in zones if h.endswith('.' + z))

    raw = defaultdict(set)    # unfiltered answers: massdns + dnsx without filter
    for k, v in p_massdns(f'{out}/L4_massdns.json', True).items():
        raw[k[0]] |= set(x.replace('CNAME:', '') for x in v[1])
    for j in load_jsonl(f'{out}/L4_dnsx_nofilter.json'):
        raw[nn(j['host'])] |= set(j.get('a', [])) | set(nn(c) for c in j.get('cname', []))
    exists = {h for h in names if raw.get(h)}
    real = {h for h in exists if not raw[h] <= wild[zone(h)] and not (raw[h] & wild[zone(h)])}
    junk = exists - real

    def got(path, field='a'):
        s = set()
        for j in load_jsonl(path):
            if j.get(field) or j.get('cname'):
                s.add(nn(j['host']))
        return s
    tools = {'dnsfast': got(f'{out}/L4_dnsfast.json'), 'dnsx': got(f'{out}/L4_dnsx.json'),
             'dnsx_nofilter': got(f'{out}/L4_dnsx_nofilter.json'),
             'massdns': {k[0] for k, v in p_massdns(f'{out}/L4_massdns.json', True).items() if v[1]}}
    print(f'\n== L4 brute {len(names)} names in {" ".join(zones)}')
    print(f'  wildcard answers per zone (dig, 3 random labels): ' +
          '; '.join(f'{z}: {len(wild[z])}' for z in zones))
    print(f'  names that exist: {len(exists)}, of them real (answer not the wildcard one): {len(real)}')
    print(f'  {"tool":14s} {"printed":>7s} {"real":>5s} {"missed":>6s} {"junk":>5s}  time')
    for n in ('dnsfast', 'dnsx', 'dnsx_nofilter', 'massdns'):
        s = tools[n]
        print(f'  {n:14s} {len(s):7d} {len(s & real):5d} {len(real - s):6d} {len(s & junk):5d}  {times(out, "L4_" + n)}')
        for h in sorted(real - s)[:8]:
            print(f'      missed {h}: {sorted(raw[h])[:3]}')
    for z in zones:
        line = '  '.join(f'{n} {len([h for h in tools[n] if h.endswith("." + z)]):3d}' for n in ('dnsfast', 'dnsx', 'massdns'))
        print(f'    {z:15s} real {len([h for h in real if h.endswith("." + z)]):3d}  {line}')


def l5(out):
    def names(p):
        try:
            return {nn(ln.split()[0]) for ln in open(p) if ln.strip() and not ln.startswith('#')
                    and ln.split()[1:2] != ['NXDOMAIN']}
        except FileNotFoundError:
            return set()
    if not os.path.exists(f'{out}/L5_ranges.txt'):
        return
    n = sum(int(e) - int(s) for s, e in (ln.split() for ln in open(f'{out}/L5_ranges.txt')))
    a, b = names(f'{out}/L5_dnsfast.txt'), names(f'{out}/L5_hexsweep.txt')
    print(f'\n== L5 gen vs hexsweep: {n} names around {len(open(f"{out}/L5_ranges.txt").readlines())} live IRP labels')
    print(f'  dnsfast  found {len(a):3d}  {times(out, "L5_dnsfast")}')
    print(f'  hexsweep found {len(b):3d}  {times(out, "L5_hexsweep")}')
    for h in sorted(a ^ b):
        print(f'    only {"dnsfast" if h in a else "hexsweep"}: {h} dig={dig(h, "A")[0]}')


def l6(out):
    print('\n== L6 wildcard detection (dnsfast wildcard vs a random label through dig)')
    d = {}
    for j in load_jsonl(f'{out}/L6_dnsfast.json'):
        d[nn(j.get('zone', j.get('host', '')))] = j
    for ln in open(f'{out}/L6_dig.txt'):
        p = ln.split()
        z, wild = p[0], len(p) > 1
        j = d.get(z, {})
        print(f'  {z:15s} dig wildcard={"yes" if wild else "no ":3s}  dnsfast={json.dumps(j)[:110]}')


# -------------------------------------------------------------- cidr test
def cidr_test(df, mc):
    rnd = random.Random(20261125)
    tmp = os.path.join(os.environ.get('TMPDIR', '/tmp'), f'livecidr.{os.getpid()}')
    os.makedirs(tmp, exist_ok=True)

    def run(cmd, data=None):
        t = time.monotonic()
        p = subprocess.run(cmd, input=data, capture_output=True, text=True)
        return p.returncode, p.stdout.split(), time.monotonic() - t

    def rand_net():
        base = rnd.choice([0x0a000000, 0xac100000, 0xc0a80000, rnd.getrandbits(32)])
        pl = rnd.choice([32, 32, 32, 31, 30, 28, 26, 24, 24, 22, 20, 16])
        a = (base + rnd.getrandbits(16 if base != 0xc0a80000 else 12)) & 0xffffffff
        return ipaddress.ip_network(f'{ipaddress.ip_address(a)}/{pl}', strict=False)

    ok = True

    def check(name, good, a, b, tdf, tmc):
        nonlocal ok
        s = 'same' if a == b else 'DIFFERENT'
        g = 'correct' if a == good else 'WRONG'
        ok &= a == good
        print(f'  {name:34s} dnsfast {g:7s} {len(a):7d} items {tdf:6.2f}s | mapcidr {"correct" if b == good else "WRONG":7s} '
              f'{len(b):7d} items {tmc:6.2f}s | {s}')
    print('\n== L7 cidr vs mapcidr (offline; truth = Python ipaddress)')
    for n in (1000, 50000):
        nets = [rand_net() for _ in range(n)]
        path = f'{tmp}/in{n}.txt'
        with open(path, 'w') as f:
            f.write('\n'.join(str(x) if x.prefixlen < 32 or rnd.random() < 0.5 else str(x.network_address) for x in nets) + '\n')
        good = sorted(ipaddress.collapse_addresses(nets))
        _, a, ta = run([df, 'cidr', '-q', path])
        _, b, tb = run([mc, '-cl', path, '-a', '-silent', '-duc'])
        key = lambda xs: sorted(ipaddress.ip_network(x if '/' in x else x + '/32') for x in xs)
        check(f'aggregate {n} random ranges', good, key(a), key(b), ta, tb)
        cnt = sum(x.num_addresses for x in good)
        _, a, ta = run([df, 'cidr', '-q', '--count', path])
        _, b, tb = run([mc, '-cl', path, '-c', '-silent', '-duc'])
        print(f'  {"count " + str(n) + " (truth " + str(cnt) + ")":34s} dnsfast {a[:1]} {ta:.2f}s | mapcidr {b[:3]} {tb:.2f}s')
    nets = [ipaddress.ip_network(f'10.{rnd.randrange(256)}.{rnd.randrange(256)}.0/{rnd.choice([24, 26, 28, 30])}', strict=False) for _ in range(200)]
    path = f'{tmp}/exp.txt'
    open(path, 'w').write('\n'.join(map(str, nets)) + '\n')
    good = sorted({ipaddress.ip_address(h) for x in nets for h in x})
    _, a, ta = run([df, 'cidr', '-q', '--expand', path])
    _, b, tb = run([mc, '-cl', path, '-silent', '-duc'])
    check('expand 200 ranges (sorted set)', good, sorted(set(map(ipaddress.ip_address, a))),
          sorted(set(map(ipaddress.ip_address, b))), ta, tb)
    print(f'    duplicates printed: dnsfast {len(a) - len(set(a))}, mapcidr {len(b) - len(set(b))}')
    big = [ipaddress.ip_network(f'{rnd.randrange(1, 223)}.{rnd.randrange(256)}.0.0/{rnd.choice([16, 18, 20])}', strict=False) for _ in range(20)]
    open(path, 'w').write('\n'.join(map(str, big)) + '\n')
    good = sorted(s for x in ipaddress.collapse_addresses(big) for s in x.subnets(new_prefix=24))
    _, a, ta = run([df, 'cidr', '-q', '--split', '24', path])
    _, b, tb = run([mc, '-cl', path, '-sbh', '256', '-silent', '-duc'])
    check('split to /24 (mapcidr -sbh 256)', good, sorted(map(ipaddress.ip_network, a)),
          sorted(map(ipaddress.ip_network, b)), ta, tb)
    base = ipaddress.ip_network('10.0.0.0/16')
    ex = [ipaddress.ip_network(f'10.0.{rnd.randrange(256)}.{rnd.randrange(0, 256, 16)}/{rnd.choice([28, 32, 24])}', strict=False) for _ in range(40)]
    good = [base]
    for e in ipaddress.collapse_addresses(ex):
        good = [s for g in good for s in (g.address_exclude(e) if e.subnet_of(g) else [g])]
    good = sorted(ipaddress.collapse_addresses(good))
    exf = f'{tmp}/ex.txt'
    open(exf, 'w').write('\n'.join(map(str, ex)) + '\n')
    _, a, ta = run([df, 'cidr', '-q', str(base), '-x', exf])
    _, b, tb = run([mc, '-cl', str(base), '-fi', exf, '-a', '-silent', '-duc'])
    key = lambda xs: sorted(ipaddress.collapse_addresses(ipaddress.ip_network(x if '/' in x else x + '/32') for x in xs))
    check('exclude 40 ranges from a /16', good, key(a), key(b), ta, tb)
    sh = f'{tmp}/sh.txt'
    open(sh, 'w').write('10.9.0.0/22\n')
    _, a, _ = run([df, 'cidr', '-q', '--shuffle', sh])
    _, b, _ = run([mc, '-cl', sh, '-si', '-silent', '-duc'])
    print(f'  {"shuffle /22":34s} dnsfast {len(a)} unique {len(set(a))} in order {a == sorted(a, key=ipaddress.ip_address)} | '
          f'mapcidr {len(b)} unique {len(set(b))} in order {b == sorted(b, key=ipaddress.ip_address)}')
    bad = f'{tmp}/bad.txt'
    open(bad, 'w').write('10.0.0.1\n10.0.0.0\nfoo\n10.0.0.300\n10.1.0.0/33\n # comment\n\n  10.0.0.2/31  \n')
    ra, a, _ = run([df, 'cidr', '-q', bad])
    rb, b, _ = run([mc, '-cl', bad, '-a', '-silent', '-duc'])
    print(f'  {"dirty input (3 bad lines)":34s} dnsfast rc={ra} {a} | mapcidr rc={rb} {b}')
    ra, a, _ = run([df, 'cidr', '-q', '--count', '0.0.0.0/0'])
    rb, b, _ = run([mc, '-cl', '0.0.0.0/0', '-c', '-silent', '-duc'])
    print(f'  {"count 0.0.0.0/0":34s} dnsfast {a} | mapcidr {b}')
    for f in os.listdir(tmp):
        os.unlink(os.path.join(tmp, f))
    os.rmdir(tmp)
    return ok


def main():
    if sys.argv[1] == '--cidr':
        sys.exit(0 if cidr_test(sys.argv[2], sys.argv[3]) else 1)
    out = sys.argv[1]
    for name, fn in (('L0', l0), ('L1', l1), ('L2', l2), ('L3', l3), ('L4', l4), ('L5', l5), ('L6', l6)):
        if any(f.startswith(name + '_') for f in os.listdir(out)):
            fn(out)
    if os.path.exists(f'{out}/L7_report.txt'):
        print(open(f'{out}/L7_report.txt').read(), end='')


if __name__ == '__main__':
    main()
