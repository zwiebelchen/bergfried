#!/usr/bin/env python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Intrusion prevention for decrypted traffic on a real FreeBSD (CI, as root in
    a throw-away VM): the installed start scripts, a tap interface,
    bergfried-icapd as nobody and an unmodified Suricata. Needs the files of
    os-bergfried-htmlfilter in place and the package suricata.
"""
import json
import os
import re
import socket
import subprocess
import sys
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'security')
sys.path.insert(0, os.path.join(ROOT, 'bergfried-htmlfilter/src/opnsense/scripts/bergfried/lib/backends'))
import inspection  # noqa: E402

STATE = '/var/db/bergfried-htmlfilter'
EVENTS = STATE + '/stats/ips_events.jsonl'
RULES = '''drop http [192.168.1.0/24] any -> $EXTERNAL_NET any (msg:"Test beacon"; flow:established,to_server; http.uri; content:"/gate.php"; sid:1000000101; rev:1;)
drop http $EXTERNAL_NET any -> [2001:db8::/64] any (msg:"Test download"; flow:established,from_server; file_data; content:"EVIL"; sid:1000000102; rev:1;)
'''


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True)
    print('$', ' '.join(args), '->', result.returncode, (result.stdout + result.stderr).strip()[-1500:], flush=True)
    return result.returncode == 0


def icap(service, client, url, answer=None):
    request = ('GET %s HTTP/1.1\r\nHost: test\r\n\r\n' % url).encode()
    parts, body = 'req-hdr=0, null-body=%d' % len(request), request
    if answer is not None:
        head = b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n'
        parts = 'req-hdr=0, res-hdr=%d, res-body=%d' % (len(request), len(request) + len(head))
        body = request + head + b'%x\r\n%s\r\n0\r\n\r\n' % (len(answer), answer)
    with socket.create_connection(('127.0.0.1', 1345), 10) as sock:
        sock.sendall(('%s icap://127.0.0.1:1345/%s ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nX-Client-IP: %s\r\nEncapsulated: %s\r\n\r\n' % (
            'REQMOD' if answer is None else 'RESPMOD', service, client, parts)).encode() + body)
        data = b''
        sock.settimeout(2)
        try:
            while not data.endswith(b'null-body=0\r\n\r\n') and not data.endswith(b'\r\n0\r\n\r\n'):
                part = sock.recv(65536)
                if not part:
                    break
                data += part
        except socket.timeout:
            pass
    return data


def events():
    try:
        with open(EVENTS) as handle:
            return [json.loads(x) for x in handle]
    except OSError:
        return []


def wait(condition, seconds):
    start = time.time()
    while time.time() - start < seconds:
        if condition():
            return time.time() - start
        time.sleep(0.02)
    return None


def main():
    script = '/usr/local/etc/rc.d/bergfried_inspection'
    os.makedirs(inspection.BASE, exist_ok=True)
    backend = inspection.Backend()
    rules, _ = inspection.convert(RULES.splitlines(), True)
    with open(inspection.BASE + '/inspection.rules', 'w') as handle:
        handle.write('\n'.join([inspection.TEST_RULE] + rules) + '\n')
    with open(inspection.BASE + '/suricata.yaml', 'w') as handle:
        handle.write(backend.config(output=inspection.OUTPUT))
    os.makedirs(STATE + '/stats', exist_ok=True)
    os.chmod(STATE, 0o755)
    subprocess.run(['chown', 'nobody', STATE + '/stats'], check=True)
    with open(STATE + '/icapd.json', 'w') as handle:
        json.dump({'listen': '127.0.0.1:1345', 'token': 'test', 'lists': [], 'stats': STATE + '/stats/stats.json',
                   'ips_required': True,
                   'mirror': {'device': '/dev/' + inspection.DEVICE, 'output': '/dev/' + inspection.OUTPUT, 'socket': inspection.ALERTS, 'events': EVENTS}}, handle)
    os.chmod(STATE + '/icapd.json', 0o644)
    assert run('suricata', '-T', '-c', inspection.BASE + '/suricata.yaml', '-l', '/tmp')
    assert run(script, 'oneinterface')
    assert run('/usr/local/etc/rc.d/bergfried_icapd', 'onestart')
    time.sleep(2)
    run('ls', '-l', '/dev/' + inspection.DEVICE, inspection.ALERTS)
    assert run(script, 'onestart')
    assert wait(lambda: os.path.exists(inspection.SOCKET), 60) is not None, 'Suricata did not start'
    time.sleep(3)
    try:
        # nothing passes before Suricata answers
        assert wait(lambda: b' 204 ' in icap('ips-request', '192.168.1.7', 'https://good.example/'), 90) is not None, 'nothing passes'
        start = time.time()
        for number in range(200):
            assert b' 204 ' in icap('ips-request', '192.168.1.7', 'https://good.example/%d' % number)
        print('%.2f ms per request, connection included' % ((time.time() - start) * 5), flush=True)
        for number in range(5):
            # the very first request is stopped, not only the server from then on
            answer = icap('ips-request', '192.168.1.7', 'https://evil%d.example/gate.php' % number)
            assert b'403 Forbidden' in answer, answer
        assert b' 204 ' in icap('ips-request', '192.168.1.7', 'https://evil0.example/')
        assert b' 204 ' in icap('ips-request', '192.168.2.8', 'https://evil0.example/gate.php')
        # Suricata reports the test requests, and its death is noticed
        def watching():
            with open(STATE + '/stats/stats.json') as handle:
                return json.load(handle)['inspection']['watching']
        assert wait(watching, 60) is not None, 'the test request is not reported'
        # the other direction, IPv6
        assert b'403 Forbidden' in icap('ips-response', '2001:db8::7', 'https://files.example/x', b'.' * 50000 + b'EVIL' + b'.' * 5000)
        assert b'403 Forbidden' not in icap('ips-response', '2001:db8::7', 'https://files.example/y', b'.' * 200000)
        assert wait(lambda: any(x['host'] == 'files.example' for x in events()), 15) is not None, 'nothing for IPv6'
        # new rules without a restart
        with open(inspection.BASE + '/inspection.rules', 'a') as handle:
            handle.write('alert http any any -> any any (msg:"New"; http.uri; content:"/new"; sid:9; rev:1;)\n')
        assert run(script, 'onereload')
        time.sleep(5)
        icap('ips-request', '192.168.1.8', 'https://new.example/new')
        assert wait(lambda: any(x['sid'] == 9 for x in events()), 15) is not None, 'reload does not work'
        # restarted filter service: device and socket are found again
        assert run('/usr/local/etc/rc.d/bergfried_icapd', 'onerestart')
        time.sleep(8)
        delay = None
        for number in range(12):
            icap('ips-request', '192.168.1.9', 'https://again%d.example/new' % number)
            delay = wait(lambda: any(x['host'].startswith('again') for x in events()), 3)
            if delay is not None:
                break
        assert delay is not None, 'nothing after a restart of bergfried-icapd'
        # one interface disappears: nothing passes, and everything recovers
        print('destroyed:', subprocess.run(['timeout', '60', 'ifconfig', inspection.OUTPUT, 'destroy']).returncode, flush=True)
        assert wait(lambda: b' 204 ' not in icap('ips-request', '192.168.1.7', 'https://good.example/'), 40) is not None, 'uninspected'
        assert run(script, 'onerestart')
        assert wait(lambda: b' 204 ' in icap('ips-request', '192.168.1.7', 'https://good.example/'), 90) is not None, 'no recovery'
        # the death of Suricata
        subprocess.run(['pkill', '-9', '-F', '/var/run/bergfried_inspection.pid'])
        assert b' 204 ' not in icap('ips-request', '192.168.1.7', 'https://good.example/')
        assert run(script, 'onestart')
        assert wait(lambda: b' 204 ' in icap('ips-request', '192.168.1.7', 'https://good.example/'), 90) is not None, 'no recovery'
        assert not re.search(r'inet ', subprocess.run(['ifconfig', inspection.DEVICE], capture_output=True, text=True).stdout)
    except AssertionError:
        run('ifconfig', inspection.DEVICE)
        run('tail', '-n', '60', '/var/log/messages')
        run('cat', STATE + '/stats/stats.json')
        raise
    finally:
        run(script, 'onestop')
        run('/usr/local/etc/rc.d/bergfried_icapd', 'onestop')
    print('OK', events())


if __name__ == '__main__':
    main()
