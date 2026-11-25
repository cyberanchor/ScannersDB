#!/usr/bin/env python3
"""fakeasn.py DIR PORT - fake RIPEstat (HTTPS), IRRd and RIPE whois servers
for "dnsfast asn" (scenario S40).

dnsfast is pointed at them by tests/failinject.so (FAKE_HOSTS=host=port) and
trusts DIR/ca.pem through SSL_CERT_FILE. Ports, from PORT up:

  PORT+0  HTTPS, certificate for stat.ripe.net
  PORT+1  HTTPS, trusted certificate for another name (host name check)
  PORT+2  IRRd (radb and ntt)
  PORT+3  RIPE whois

The AS number in the query picks the behaviour; every complete reply holds
the same 40 prefixes 10.N.0.0/16 (N = 0..39):

  AS1  complete reply (HTTPS: Content-Length, then close_notify)
  AS2  cut short: HTTPS sends half of the Content-Length body and closes
       without close_notify; IRRd and whois stop in the middle of the last
       prefix ("10.39.0.0/1" instead of "10.39.0.0/16")
  AS3  HTTPS chunked, complete
  AS4  HTTPS chunked, the last chunk and the terminator never arrive
  AS5  HTTPS without Content-Length and chunking, ends with close_notify
  AS6  HTTPS without Content-Length and chunking, half the body, no close_notify
"""
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading

DIR, PORT = sys.argv[1], int(sys.argv[2])
PFX = [f'10.{n}.0.0/16' for n in range(40)]


def cert(name):
    key, crt = f'{DIR}/{name}.key', f'{DIR}/{name}.pem'
    if not os.path.exists(crt):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2',
                        '-subj', f'/CN={name}', '-addext', f'subjectAltName=DNS:{name}',
                        '-keyout', key, '-out', crt], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return crt, key


def asn_of(q):
    m = re.search(rb'AS(\d+)', q)
    return int(m.group(1)) if m else 0


def read_until(c, end):
    q = b''
    while end not in q and len(q) < 8192:
        d = c.recv(4096)
        if not d:
            break
        q += d
    return q


def https(c):
    q = read_until(c, b'\r\n\r\n')
    a = asn_of(q)
    body = ('{"data":{"prefixes":[' + ','.join(
        '{"prefix":"%s","timelines":[]}' % p for p in PFX) + ']}}').encode()
    half = body[:len(body) // 2]
    hdr = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n'
    if a in (1, 2):
        c.sendall((hdr + f'Content-Length: {len(body)}\r\n\r\n').encode() +
                  (body if a == 1 else half))
    elif a in (3, 4):
        out = (hdr + 'Transfer-Encoding: chunked\r\n\r\n').encode()
        for i in range(0, len(body), 300):
            ch = body[i:i + 300]
            if a == 4 and i + 300 >= len(body):
                break
            out += b'%x\r\n%s\r\n' % (len(ch), ch)
        if a == 3:
            out += b'0\r\n\r\n'
        c.sendall(out)
    elif a in (5, 6):
        c.sendall((hdr + '\r\n').encode() + (body if a == 5 else half))
    return a in (1, 3, 5)		# clean TLS close?


def irrd(c):
    a = asn_of(read_until(c, b'\n'))
    data = ' '.join(PFX) + '\n'
    if a == 1:
        c.sendall(b'A%d\n%s' % (len(data), data.encode()) + b'C\n')
    elif a == 2:
        c.sendall(b'A%d\n%s' % (len(data), data.encode()[:-2]))
    else:
        c.sendall(b'D\n')


def whois(c):
    a = asn_of(read_until(c, b'\n'))
    t = '% This is the RIPE Database query service.\n\n'
    t += ''.join(f'route:          {p}\norigin:         AS{a}\n\n' for p in PFX)
    t += '% This query was served by the RIPE Database Query Service (FAKE)\n\n\n'
    if a == 2:
        t = t[:t.index('10.39.0.0/16') + len('10.39.0.0/1')]
    c.sendall(t.encode())


def serve(port, handler, ctx=None):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('127.0.0.1', port))
    ls.listen(16)
    while True:
        c, _ = ls.accept()
        c.settimeout(5)
        try:
            if ctx:
                c = ctx.wrap_socket(c, server_side=True)
                if handler(c):
                    c.unwrap()
            else:
                handler(c)
        except (OSError, ssl.SSLError):
            pass
        finally:
            c.close()


def tls(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*cert(name))
    return ctx


good = tls('stat.ripe.net')
bad = tls('other.example')
# both certificates are trusted, so PORT+1 fails on the host name alone
with open(f'{DIR}/ca.pem', 'w') as f:
    for n in ('stat.ripe.net', 'other.example'):
        f.write(open(f'{DIR}/{n}.pem').read())
for port, h, ctx in ((PORT, https, good), (PORT + 1, https, bad), (PORT + 2, irrd, None),
                     (PORT + 3, whois, None)):
    threading.Thread(target=serve, args=(port, h, ctx), daemon=True).start()
signal.signal(signal.SIGINT, lambda *_: os._exit(0))
signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
print('ready', flush=True)
while True:
    signal.pause()
