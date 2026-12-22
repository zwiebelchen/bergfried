"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Does the malware scan find malware? Sends the EICAR test file, which every
    scanner reports although it is harmless, to the ICAP service of the web
    proxy the way Squid would send a download.
"""
import re
import socket

# in two parts, or scanners report this file
EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
URL = re.compile(r'^icap://(\[[0-9a-fA-F:]+\]|[^/:\[\]]+)(?::(\d+))?/(\S*)$')


def scan(url, content, timeout=20):
    """ :return: (number of the ICAP answer, first line of the web answer or '') """
    match = URL.match(url or '')
    if match is None:
        raise ValueError('no ICAP address: %s' % url)
    host, port = match.group(1).strip('[]'), int(match.group(2) or 1344)
    request = b'GET http://bergfried-check.invalid/check.com HTTP/1.1\r\nHost: bergfried-check.invalid\r\n\r\n'
    head = b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n' % len(content)
    message = (b'RESPMOD %s ICAP/1.0\r\nHost: bergfried\r\nAllow: 204\r\nConnection: close\r\n'
               b'Encapsulated: req-hdr=0, res-hdr=%d, res-body=%d\r\n\r\n' % (url.encode(), len(request), len(request) + len(head)) +
               request + head + b'%x\r\n%s\r\n0\r\n\r\n' % (len(content), content))
    data = b''
    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(message)
        while len(data) < 65536:
            head, end, rest = data.partition(b'\r\n\r\n')
            # the head of the web answer follows the one of ICAP
            if end and (b' 200 ' not in head.split(b'\r\n')[0] or b'\r\n\r\n' in rest):
                break
            part = sock.recv(8192)
            if not part:
                break
            data += part
    head, _, rest = data.partition(b'\r\n\r\n')
    match = re.match(rb'ICAP/1\.\d (\d+)', head)
    if match is None:
        raise ValueError('no answer')
    return int(match.group(1)), rest.split(b'\r\n')[0].decode('latin-1') if match.group(1) == b'200' else ''


def finds_malware(url):
    """ :return: (works, detail) """
    try:
        code, answer = scan(url, EICAR.encode())
    except (OSError, ValueError) as exc:
        return False, 'the scan service (c-icap) does not answer: %s' % exc
    if code == 200 and ' 200' not in answer[:13]:
        return True, 'the test virus was found'
    if code == 200:
        # replaced by a page that says so
        return True, 'the test virus was replaced'
    if code == 204:
        return False, 'the test virus was not found: is ClamAV running, are its signatures loaded?'
    return False, 'the scan service (c-icap) reports error %d, is ClamAV running?' % code
