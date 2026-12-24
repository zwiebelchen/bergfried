#!/usr/bin/env python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Damaged packets for bergfried-dpid: fuzz-dpi.py <bergfried-dpid built with sanitizers> <folder with captures> <seconds>

    gcc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$NDPI/include -o dpid-asan bergfried-dpid.c \\
        $NDPI/lib/libndpi.a -lpcap -lm -lpthread
"""
import glob
import os
import random
import struct
import subprocess
import sys
import tempfile
import time

RULE = 'rule bergfried_dpi_0123456789abcdef any '
CONF = ['license lgpl', 'exclude 192.168.0.0/16', RULE + 'bittorrent,wireguard,unknown,quic,tls', 'inline 8021']


def packets(name):
    """ :return: (header, [packet with its header]) of a small capture, none for other formats """
    data = open(name, 'rb').read(400000)
    if data[:4] != b'\xd4\xc3\xb2\xa1':
        return None, []
    result, at = [], 24
    while at + 16 <= len(data) and len(result) < 300:
        size = struct.unpack_from('<I', data, at + 8)[0]
        if at + 16 + size > len(data):
            break
        result.append(data[at:at + 16 + size])
        at += 16 + size
    return data[:24], result


def change(rnd, packet):
    head, body = packet[:8], bytearray(packet[16:])
    for _ in range(rnd.choice((0, 0, 1, 1, 2, 5))):
        # mostly in the headers: lengths, offsets, options, fragments
        at = rnd.randrange(min(len(body), rnd.choice((60, 90, 2000))) or 1)
        kind = rnd.randrange(5)
        if not body:
            break
        if kind == 0:
            body[at] = rnd.randrange(256)
        elif kind == 1:
            body[at] ^= 1 << rnd.randrange(8)
        elif kind == 2:
            del body[at:]
        elif kind == 3:
            body[at:at + 2] = rnd.choice((b'\0\0', b'\xff\xff', b'\x80\0', b'\0\1'))
        else:
            body[at:at] = bytes(rnd.randrange(256) for _ in range(rnd.randrange(30)))
    return head + struct.pack('<II', len(body), len(body)) + bytes(body)


def main(daemon, folder, seconds):
    rnd = random.Random()
    names = [x for x in glob.glob(os.path.join(folder, '*.pcap')) if packets(x)[1]]
    print('%d captures' % len(names))
    work = tempfile.mkdtemp()
    conf, file = os.path.join(work, 'conf'), os.path.join(work, 'x.pcap')
    open(conf, 'w').write('\n'.join(CONF) + '\n')
    end, runs, count = time.time() + seconds, 0, 0
    while time.time() < end:
        header, result = packets(rnd.choice(names))
        result = [change(rnd, x) for x in result for _ in range(rnd.choice((1, 1, 2)))]
        if rnd.random() < .2:
            rnd.shuffle(result)
        open(file, 'wb').write(header + b''.join(result))
        for option in ([], ['-i']):
            done = subprocess.run([daemon, '-c', conf, '-r', file, '-n'] + option, capture_output=True, text=True, errors='replace', timeout=120, env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0'))
            if done.returncode:
                sys.exit('crashed with %s %s:\n%s' % (file, option, done.stderr[-4000:]))
        runs, count = runs + 1, count + len(result)
    print('%d runs, %d packets, no crash' % (runs, count))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]))
