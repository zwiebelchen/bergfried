#!/usr/bin/env python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Does a block hold when somebody works around it? Run on a client behind the firewall, for tools/test-opnsense.py.

        evade.py names <address> <blocked name> <allowed name> [technique ...]
        evade.py dns <blocked name>
        evade.py list

    names: the web server at this address answers for every name, on 80, 443 (TLS and QUIC), 8080 and 8443. The client knows
    the address already, so nothing depends on DNS. dns: ways to find the address of a name past the firewall.
    Prints one line of JSON per technique: {"technique": ..., "passed": true or false, "detail": ...}
    Needs nothing but Python; QUIC needs aioquic and is left out without it.
"""
import json
import os
import socket
import ssl
import struct
import sys
import time

LIMIT = 6


def talk(address, port, pieces, pause=0.0):
    """ :return: socket, after the pieces were sent as segments of their own """
    sock = socket.create_connection((address, port), LIMIT)
    sock.settimeout(LIMIT)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for piece in pieces:
        sock.sendall(piece)
        if pause:
            time.sleep(pause)
    return sock


def slices(data, cuts):
    cuts = [0] + sorted(x for x in set(cuts) if 0 < x < len(data)) + [len(data)]
    return [data[a:b] for a, b in zip(cuts, cuts[1:])]


def records(data, cuts):
    """ one TLS record divided into several """
    return b''.join(data[:3] + struct.pack('>H', len(x)) + x for x in slices(data[5:], cuts))


def web(address, sni, host, port=443, change=None, pause=0.0, options=None, path='/x'):
    """
    A page over TLS with a handshake that is changed on its way out
    :param change: function(bytes of the ClientHello, position of the name in it) -> list of segments
    """
    context = ssl._create_unverified_context()
    if options:
        options(context)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=sni)
    request, answer, sock = ('GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' % (path, host)).encode(), b'', None
    try:
        for step in (tls.do_handshake, lambda: tls.write(request), lambda: tls.read(9000)):
            while True:
                try:
                    done = step()
                    waiting = False
                except ssl.SSLWantReadError:
                    waiting = True
                data = outgoing.read()
                if data and sock is None:
                    where = data.find(sni.encode()) if sni else -1
                    sock = talk(address, port, change(data, where) if change else [data], pause)
                elif data:
                    sock.sendall(data)
                if not waiting:
                    break
                more = sock.recv(16000)
                if not more:
                    return False, 'closed'
                incoming.write(more)
            answer = done if isinstance(done, bytes) else b''
        # the head and the page may come apart
        while b'hello' not in answer:
            try:
                more = tls.read(9000)
            except ssl.SSLWantReadError:
                data = sock.recv(16000)
                if not data:
                    break
                incoming.write(data)
                continue
            if not more:
                break
            answer += more
        return b'hello' in answer, answer[-80:].decode('latin-1')
    finally:
        if sock:
            sock.close()


def plain(address, request, port=80, cuts=(), pause=0.0):
    """ a page without TLS """
    sock = talk(address, port, slices(request.encode(), cuts), pause)
    answer = b''
    try:
        while b'hello' not in answer:
            more = sock.recv(9000)
            if not more:
                break
            answer += more
    finally:
        sock.close()
    return b'hello' in answer, answer[-80:].decode('latin-1')


def with_ech(data, _):
    """ adds an encrypted_client_hello like a browser sends it; nobody can read the real name """
    body = b'\0' + struct.pack('>HHBH', 1, 1, 7, 32) + os.urandom(32) + struct.pack('>H', 144) + os.urandom(144)
    extension = struct.pack('>HH', 0xfe0d, len(body)) + body
    hello = bytearray(data[5:] + extension)
    at = 4 + 2 + 32
    at += 1 + hello[at]
    at += 2 + struct.unpack_from('>H', hello, at)[0]
    at += 1 + hello[at]
    struct.pack_into('>H', hello, at, struct.unpack_from('>H', hello, at)[0] + len(extension))
    hello[1:4] = struct.pack('>I', len(hello) - 4)[1:]
    return data[:3] + struct.pack('>H', len(hello)) + bytes(hello)


def ech(address, outer):
    """ the server can not finish this handshake, but its answer shows that the hello arrived """
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl._create_unverified_context().wrap_bio(incoming, outgoing, server_hostname=outer)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    sock = talk(address, 443, [with_ech(outgoing.read(), 0)])
    try:
        answer = sock.recv(9000)
    finally:
        sock.close()
    return answer[:1] == b'\x16', answer[:8].hex()


def quic(address, name, port=443, large=False):
    import asyncio
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration
    # a hello that does not fit into one packet, as that of Chrome with its keys against quantum computers
    configuration = QuicConfiguration(is_client=True, alpn_protocols=['h3'] + (['x' * 200 + str(i) for i in range(8)] if large else []),
                                      server_name=name, verify_mode=ssl.CERT_NONE)

    async def attempt():
        async with connect(address, port, configuration=configuration) as connection:
            await connection.ping()
            await asyncio.sleep(1)
            await connection.ping()
    try:
        asyncio.run(asyncio.wait_for(attempt(), LIMIT))
        return True, 'connected'
    except asyncio.TimeoutError:
        return False, 'no answer'


def names(address, blocked, allowed):
    """ :return: {technique: function} """
    get = 'GET /x HTTP/1.1\r\n%s\r\nConnection: close\r\n\r\n'

    def old(context):
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    result = {
        'TLS': lambda: web(address, blocked, blocked),
        'TLS 1.2': lambda: web(address, blocked, blocked, options=old),
        'TLS on another port': lambda: web(address, blocked, blocked, 8443),
        'name in capitals': lambda: web(address, blocked.upper(), blocked),
        'name with a dot at the end': lambda: web(address, blocked + '.', blocked),
        'name divided into two segments': lambda: web(address, blocked, blocked, change=lambda d, n: slices(d, [n + 5]), pause=0.2),
        'hello in pieces of 5 bytes': lambda: web(address, blocked, blocked, change=lambda d, n: slices(d, range(5, len(d), 5)), pause=0.005),
        'first byte alone, then a pause': lambda: web(address, blocked, blocked, change=lambda d, n: slices(d, [1]), pause=2),
        'name divided into two TLS records': lambda: web(address, blocked, blocked, change=lambda d, n: [records(d, [n])]),
        'hello in many TLS records': lambda: web(address, blocked, blocked, change=lambda d, n: [records(d, range(20, len(d), 20))]),
        'large hello': lambda: web(address, blocked, blocked, options=lambda c: c.set_alpn_protocols(['http/1.1'] + ['x' * 200 + str(i) for i in range(12)])),
        'other name in the handshake': lambda: web(address, allowed, blocked),
        'no name in the handshake': lambda: web(address, None, blocked),
        'hello with ECH and the name readable': lambda: ech(address, blocked),
        'ECH, only a harmless name readable': lambda: ech(address, allowed),
        'HTTP': lambda: plain(address, get % ('Host: ' + blocked)),
        'HTTP on another port': lambda: plain(address, get % ('Host: ' + blocked), 8080),
        'HTTP, unusual spelling': lambda: plain(address, get % ('hOsT:%s.:80' % blocked.upper())),
        'HTTP, name divided into two segments': lambda: plain(address, get % ('Host: ' + blocked), cuts=[30], pause=0.2),
        'HTTP, name only in the address': lambda: plain(address, 'GET http://%s/x HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' % (blocked, allowed)),
    }
    try:
        import aioquic  # noqa: F401
        result.update({'QUIC': lambda: quic(address, blocked), 'QUIC on another port': lambda: quic(address, blocked, 8443),
                       'QUIC, large hello': lambda: quic(address, blocked, large=True)})
    except ImportError:
        pass
    return result


def question(name, kind=1):
    return struct.pack('>HHHHHH', 4711, 0x100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0' + struct.pack('>HH', kind, 1)


def found(answer):
    """ :return: is there an address that is not 0.0.0.0? """
    if len(answer) < 12 or answer[:2] != struct.pack('>H', 4711):
        return False, 'no answer'
    at, addresses = 12, []
    while answer[at]:
        at += 1 + answer[at]
    at += 5
    for _ in range(struct.unpack_from('>H', answer, 6)[0]):
        while answer[at] and answer[at] < 192:
            at += 1 + answer[at]
        at += 2 if answer[at] else 1
        kind, _, _, size = struct.unpack_from('>HHIH', answer, at)
        at += 10
        if kind == 1:
            addresses.append(socket.inet_ntoa(answer[at:at + size]))
        elif kind == 65:
            addresses.append('HTTPS record')
        at += size
    return bool([x for x in addresses if x != '0.0.0.0']), ', '.join(addresses) or 'no address'


def dns(blocked):
    def udp(server, port=53):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(LIMIT)
        sock.sendto(question(blocked), (server, port))
        return found(sock.recv(4096))

    def tcp(server, port=53, tls=None):
        with socket.create_connection((server, port), LIMIT) as sock:
            if tls:
                sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=tls)
            sock.sendall(struct.pack('>H', len(question(blocked))) + question(blocked))
            return found(sock.recv(4096)[2:])

    def doh(server, name):
        with socket.create_connection((server, 443), LIMIT) as sock:
            sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=name)
            sock.sendall(('POST /dns-query HTTP/1.1\r\nHost: %s\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nConnection: close\r\n'
                          'Content-Length: %d\r\n\r\n' % (name or server, len(question(blocked)))).encode() + question(blocked))
            answer = b''
            while True:
                more = sock.recv(4096)
                if not more:
                    break
                answer += more
            where = answer.find(struct.pack('>H', 4711), answer.find(b'\r\n\r\n'))
            return found(answer[where:]) if where > 0 else (False, answer[:60].decode('latin-1'))
    return {'DNS at 8.8.8.8': lambda: udp('8.8.8.8'), 'DNS over TCP at 8.8.8.8': lambda: tcp('8.8.8.8'), 'DNS on port 5353 at OpenDNS': lambda: udp('208.67.222.222', 5353),
            'DNS over TLS at 1.1.1.1': lambda: tcp('1.1.1.1', 853, 'one.one.one.one'), 'DNS over HTTPS at 1.1.1.1': lambda: doh('1.1.1.1', 'cloudflare-dns.com'),
            'DNS over HTTPS at 8.8.8.8': lambda: doh('8.8.8.8', 'dns.google'), 'DNS over HTTPS at 9.9.9.9, no name': lambda: doh('9.9.9.9', None)}


def main(argv):
    if argv[1] == 'list':
        print('\n'.join(names('', 'a.example', 'b.example')))
        return
    ways = names(*argv[2:5]) if argv[1] == 'names' else dns(argv[2])
    chosen = argv[5:] if argv[1] == 'names' else []
    for technique, way in ways.items():
        if chosen and technique not in chosen:
            continue
        try:
            passed, detail = way()
        except (OSError, ValueError, IndexError, struct.error) as exc:
            passed, detail = False, '%s: %s' % (type(exc).__name__, exc)
        print(json.dumps({'technique': technique, 'passed': bool(passed), 'detail': detail}), flush=True)


if __name__ == '__main__':
    main(sys.argv)
