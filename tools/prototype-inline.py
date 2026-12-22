#!/usr/bin/env python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Prototype: intrusion prevention for decrypted traffic that waits for the
    verdict. The plain text goes THROUGH an unmodified Suricata in IPS mode, from
    one tap interface to another. A packet that comes out is permitted; Suricata
    never says "clean" in any other way. Measures the delay. Root, Linux
    (AF_PACKET) or FreeBSD (netmap).

        prototype-inline.py [rules.rules]
"""
import fcntl
import json
import os
import re
import select
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..',
                                'security/bergfried-htmlfilter/src/opnsense/scripts/bergfried/lib/backends'))
import inspection  # noqa: E402

LINUX = sys.platform == 'linux'
TAPS = ('bfin0', 'bfout0') if LINUX else ('tap3401', 'tap3402')
CLIENT = '192.168.1.7'
RULES = '''drop http any any -> any any (msg:"beacon"; flow:established,to_server; http.uri; content:"/gate.php"; sid:1; rev:1;)
drop http any any -> any any (msg:"download"; flow:established,from_server; file_data; content:"EVIL"; sid:2; rev:1;)
alert http any any -> any any (msg:"only reported"; flow:established,to_server; http.uri; content:"/watch"; sid:3; rev:1;)
'''


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode:
        print('$', ' '.join(args), '->', result.returncode, (result.stdout + result.stderr).strip()[-600:], flush=True)
    return result


def open_tap(name):
    if LINUX:
        fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH22x', name.encode(), 0x1002))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            fcntl.ioctl(sock, 0x8914, struct.pack('16sH22x', name.encode(), 1 | 0x100))
        try:
            with open('/proc/sys/net/ipv6/conf/%s/disable_ipv6' % name, 'w') as handle:
                handle.write('1')
        except OSError:
            pass
        return fd
    run('ifconfig', name, 'create')
    fd = os.open('/dev/' + name, os.O_RDWR | os.O_NONBLOCK)
    run('ifconfig', name, 'inet6', 'ifdisabled')
    run('ifconfig', name, 'promisc', 'up')
    return fd


def checksum(data):
    data += b'\0' * (len(data) % 2)
    value = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while value >> 16:
        value = (value & 0xffff) + (value >> 16)
    return ~value & 0xffff


class Inline:
    def __init__(self):
        self.write, self.read = open_tap(TAPS[0]), open_tap(TAPS[1])
        self.number = 0

    def drain(self):
        while select.select([self.read], [], [], 0)[0]:
            os.read(self.read, 65536)

    def connection(self, request, answer=b''):
        """ :return: (all parts came out, seconds until the last one) """
        self.number += 1
        server, port = '198.18.%d.%d' % (self.number >> 8 & 255, self.number & 255), 20000 + self.number % 40000
        seq, frames = [1000, 5000], []

        def packet(side, flags, data=b''):
            ends = [(CLIENT, port), (server, 80)]
            src, dst = ends[side], ends[1 - side]
            tcp = struct.pack('!HHIIBBHHH', src[1], dst[1], seq[side], seq[1 - side] if flags & 16 else 0, 80, flags, 65535, 0, 0) + data
            pseudo = socket.inet_aton(src[0]) + socket.inet_aton(dst[0]) + struct.pack('!BBH', 0, 6, len(tcp))
            tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
            head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, socket.inet_aton(src[0]), socket.inet_aton(dst[0]))
            head = head[:10] + struct.pack('!H', checksum(head)) + head[12:]
            macs = [b'\x02\xbf\0\0\0\1', b'\x02\xbf\0\0\0\2']
            frames.append(macs[1 - side] + macs[side] + b'\x08\0' + head + tcp)
            seq[side] += len(data) + (1 if flags & 3 else 0)
        packet(0, 2), packet(1, 18), packet(0, 16)
        for side, data in ((0, request), (1, answer)):
            for start in range(0, len(data), 1400):
                packet(side, 24, data[start:start + 1400])
                packet(1 - side, 16)
        packet(1, 17), packet(0, 17), packet(1, 16)
        wanted = socket.inet_aton(server)
        started, count = time.perf_counter(), 0
        for frame in frames:
            os.write(self.write, frame)
            # no more than the queues hold
            while select.select([self.read], [], [], 0)[0]:
                count += wanted in os.read(self.read, 65536)
        while count < len(frames):
            if not select.select([self.read], [], [], 1.0)[0]:
                return False, time.perf_counter() - started, count, len(frames)
            count += wanted in os.read(self.read, 65536)
        return True, time.perf_counter() - started, count, len(frames)


def config(base):
    text = inspection.CONFIG % {'base': base, 'device': TAPS[0], 'alerts': base + '/alerts.sock', 'socket': base + '/command.sock',
                                'suricata': '/etc/suricata' if LINUX else '/usr/local/etc/suricata'}
    text = re.sub(r'filetype: unix_dgram\n(\s+)filename: \S+', r'filetype: regular\n\1filename: eve.json', text)
    text = text.replace('  inline: no\n', '  inline: yes\n').replace('checksum-validation: no', 'checksum-validation: no\n  midstream: no')
    key = 'af-packet' if LINUX else 'netmap'
    items = ''.join('  - interface: %s\n    threads: 1\n    copy-mode: ips\n    copy-iface: %s\n%s' % (
        a, b, '    cluster-id: %d\n    cluster-type: cluster_flow\n    defrag: no\n    use-mmap: yes\n    tpacket-v3: no\n    ring-size: 4096\n' % n if LINUX else
        '    disable-promisc: no\n    checksum-checks: no\n') for n, (a, b) in enumerate((TAPS, TAPS[::-1]), 90))
    return re.sub(r'pcap:\n(  .*\n)+', '%s:\n%s' % (key, items), text)


def main():
    base = tempfile.mkdtemp(prefix='inline-')
    rules = RULES
    if len(sys.argv) > 1:
        rules += open(sys.argv[1]).read()
    open(base + '/inspection.rules', 'w').write(rules)
    open(base + '/suricata.yaml', 'w').write(config(base))
    line = Inline()
    log = open(base + '/out.log', 'w')
    suricata = subprocess.Popen(['suricata', '-c', base + '/suricata.yaml', '-l', base, '--af-packet' if LINUX else '--netmap',
                                 '--set', 'logging.outputs.0.console.enabled=yes'], stdout=log, stderr=log)
    get = b'GET %s HTTP/1.1\r\nHost: a.example\r\n\r\n'
    ok = b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n'
    failed = []
    try:
        for _ in range(240):
            if line.connection(get % b'/start')[0]:
                break
            if suricata.poll() is not None:
                raise SystemExit('Suricata ended:\n' + open(base + '/out.log').read()[-3000:])
        else:
            raise SystemExit('nothing comes out:\n' + open(base + '/out.log').read()[-3000:])
        time.sleep(1)
        line.drain()
        cases = [('request', get % b'/page', b'', True), ('page 50 kB', get % b'/page', ok % 50000 + b'x' * 50000, True),
                 ('file 1 MB', get % b'/file', ok % 1000000 + b'x' * 1000000, True), ('only reported', get % b'/watch', b'', True),
                 ('attack in the request', get % b'/gate.php', b'', False),
                 ('attack at the end of a page', get % b'/page', ok % 50000 + b'x' * 49996 + b'EVIL', False)]
        for name, request, answer, passes in cases:
            times, wrong, counts = [], 0, []
            for _ in range(200 if len(answer) < 100000 and passes else 10):
                came, seconds, count, total = line.connection(request, answer)
                wrong += came != passes
                counts.append('%d/%d' % (count, total))
                times.append(seconds * 1000)
            times.sort()
            print('%-30s %s  median %7.2f ms  99%% %7.2f ms  packets %s%s' % (
                name, 'passes ' if passes else 'blocked', statistics.median(times), times[int(len(times) * .99) - 1], counts[-1],
                '  WRONG %d of %d' % (wrong, len(times)) if wrong else ''), flush=True)
            if wrong:
                failed.append(name)
        with open(base + '/eve.json') as handle:
            alerts = [json.loads(x)['alert'] for x in handle if '"alert"' in x]
        print('alerts:', {x['signature']: x['action'] for x in alerts})
    finally:
        suricata.terminate()
        try:
            suricata.wait(20)
        except subprocess.TimeoutExpired:
            suricata.kill()
        if not LINUX:
            for name in TAPS:
                run('ifconfig', name, 'destroy')
    if failed:
        print(open(base + '/out.log').read()[-2500:])
        raise SystemExit('wrong: %s' % ', '.join(failed))


if __name__ == '__main__':
    main()
