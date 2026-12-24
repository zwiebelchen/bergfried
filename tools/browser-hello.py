#!/usr/bin/env python3
"""
Opens a connection like Chrome (or, with "app", like an app of Google) and prints who has signed the certificate of
the answer. Only as far as os-bergfried-tls can tell them apart, for the test of "decrypt only browsers".

    python3 browser-hello.py <server> <text that is looked for in the certificates> [app]
"""
import os
import socket
import struct
import sys

server, wanted, app = sys.argv[1], sys.argv[2].encode(), len(sys.argv) > 3
values = {0: struct.pack('>HBH', len(server) + 3, 0, len(server)) + server.encode(), 5: b'\1\0\0\0\0', 10: b'\0\4\0\x17\0\x18', 11: b'\1\0', 13: b'\0\6\4\1\x08\4\4\3',
          23: b'', 0x44cd: b'', 0xff01: b'\0'}
if not app:
    values.update({0xca34: b'\0\0', 0xfe0d: b'\0' * 8})
body = b''.join(struct.pack('>HH', x, len(y)) + y for x, y in values.items())
# TLS 1.2: there the certificate is readable for everybody
message = b'\3\3' + os.urandom(32) + b'\0' + b'\0\x08\xc0\x2f\xc0\x30\xc0\x2b\xc0\x2c' + b'\1\0' + struct.pack('>H', len(body)) + body
message = b'\1' + struct.pack('>I', len(message))[1:] + message
with socket.create_connection((server, 443), 9) as sock:
    sock.sendall(b'\x16\3\1' + struct.pack('>H', len(message)) + message)
    sock.settimeout(9)
    answer = b''
    try:
        while len(answer) < 20000 and wanted not in answer:
            more = sock.recv(9000)
            if not more:
                break
            answer += more
    except OSError:
        pass
print('found' if wanted in answer else 'other certificate' if len(answer) > 500 else 'no certificate %r' % answer[:40])
