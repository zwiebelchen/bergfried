#!/usr/bin/env python3
"""
Which program opens a connection? Reads a recording of tcpdump and prints for every TLS connection the time, the server
name and the fingerprint of the client (JA4), as far as two programs differ in it. Nothing but the first message of the
client is looked at, which is not encrypted.

    tcpdump -ni <interface> -s 0 -w /tmp/apps.pcap 'host 10.10.12.2 and tcp dst port 443'
    python3 tls-fingerprint.py /tmp/apps.pcap
"""
import hashlib
import socket
import struct
import sys
import time


def packets(filename):
    with open(filename, 'rb') as handle:
        head = handle.read(24)
        order = '<' if head[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        if struct.unpack(order + 'I', head[:4])[0] not in (0xa1b2c3d4, 0xa1b23c4d):
            sys.exit('not a recording of tcpdump')
        link = struct.unpack(order + 'I', head[20:24])[0] & 0xffff
        while True:
            head = handle.read(16)
            if len(head) < 16:
                return
            seconds, _, size, _ = struct.unpack(order + 'IIII', head)
            data = handle.read(size)
            # Ethernet, BSD loopback (OpenVPN on FreeBSD), raw IP
            if link == 1:
                data = data[18:] if data[12:14] == b'\x81\x00' else data[14:]
            elif link in (0, 108):
                data = data[4:]
            yield seconds, data


def segments(filename):
    """ :return: time, (client, port, server, port), sequence number, data """
    for seconds, data in packets(filename):
        if len(data) < 40:
            continue
        if data[0] >> 4 == 4 and data[9] == 6:
            start, end, family = (data[0] & 15) * 4, struct.unpack('>H', data[2:4])[0], socket.AF_INET
            addresses = data[12:16], data[16:20]
        elif data[0] >> 4 == 6 and data[6] == 6:
            start, end, family = 40, 40 + struct.unpack('>H', data[4:6])[0], socket.AF_INET6
            addresses = data[8:24], data[24:40]
        else:
            continue
        tcp = data[start:end or len(data)]
        if len(tcp) < 20:
            continue
        source, target, sequence = struct.unpack('>HHI', tcp[:8])
        payload = tcp[(tcp[12] >> 4) * 4:]
        if payload:
            yield seconds, (socket.inet_ntop(family, addresses[0]), source, socket.inet_ntop(family, addresses[1]), target), sequence, payload


def client_hello(stream):
    """ :return: the message, None while it is not complete, False when it is something else """
    message, at = b'', 0
    while at + 5 <= len(stream):
        if stream[at] != 22:
            return False
        size = struct.unpack('>H', stream[at + 3:at + 5])[0]
        message += stream[at + 5:at + 5 + size]
        at += 5 + size
        if message and message[0] != 1:
            return False
        if len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], 'big'):
            return message[4:4 + int.from_bytes(message[1:4], 'big')]
    return None if not stream or stream[0] == 22 else False


def numbers(data):
    """ without the random values a client mixes in (GREASE) """
    return [x for x in struct.unpack('>%dH' % (len(data) // 2), data[:len(data) // 2 * 2]) if x & 0x0f0f != 0x0a0a]


def short(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else '0' * 12


def fingerprint(message):
    """ :return: (server name, JA4) """
    version = struct.unpack('>H', message[:2])[0]
    at = 34 + 1 + message[34]
    size = struct.unpack('>H', message[at:at + 2])[0]
    ciphers = numbers(message[at + 2:at + 2 + size])
    at += 2 + size
    at += 1 + message[at]
    extensions, name, protocol, signatures = [], '', '00', []
    end = at + 2 + struct.unpack('>H', message[at:at + 2])[0] if at + 2 <= len(message) else 0
    at += 2
    while at + 4 <= end:
        kind, size = struct.unpack('>HH', message[at:at + 4])
        data = message[at + 4:at + 4 + size]
        at += 4 + size
        if kind & 0x0f0f == 0x0a0a:
            continue
        extensions.append(kind)
        if kind == 0 and len(data) > 5:
            name = data[5:].decode(errors='replace')
        elif kind == 16 and len(data) > 3:
            first = data[3:3 + data[2]].decode(errors='replace')
            protocol = first[0] + first[-1]
        elif kind == 13:
            signatures = numbers(data[2:])
        elif kind == 43:
            version = max(numbers(data[1:]) or [version])
    label = {0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10'}.get(version, '00')
    rest = ','.join('%04x' % x for x in sorted(extensions) if x not in (0, 16))
    return name, 't%s%s%02d%02d%s_%s_%s' % (
        label, 'd' if 0 in extensions else 'i', min(len(ciphers), 99), min(len(extensions), 99), protocol, short(','.join('%04x' % x for x in sorted(ciphers))),
        short(rest + ('_' + ','.join('%04x' % x for x in signatures) if signatures else '')))


def connections(filename):
    waiting = {}
    for seconds, key, sequence, payload in segments(filename):
        parts = waiting.setdefault(key, {})
        if parts is None:
            continue
        parts.setdefault(sequence, payload)
        begin = min(parts)
        stream, at = b'', begin
        for number in sorted(parts):
            if number > at:
                break
            stream += parts[number][at - number:]
            at = max(at, number + len(parts[number]))
        message = client_hello(stream)
        if message is None and len(parts) < 12:
            continue
        waiting[key] = None
        if message:
            yield (seconds, key[0]) + fingerprint(message)


if __name__ == '__main__':
    seen = {}
    for when, client, server, print_ in connections(sys.argv[1]):
        print('%s  %-15s  %-38s  %s' % (time.strftime('%H:%M:%S', time.localtime(when)), client, print_, server))
        seen.setdefault(print_, set()).add(server)
    print('\n%d different fingerprints' % len(seen))
    for print_, names in sorted(seen.items()):
        print('%s  %s' % (print_, ', '.join(sorted(names))[:300]))
