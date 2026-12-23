"""
Data loss prevention under load: speaks ICAP with the real service, as Squid does, for many clients at once.
"""
import io
import json
import os
import socket
import subprocess
import threading
import time
import zipfile

import pytest

from test_htmlfilter import ICAPD, _free_port, _wait

pytestmark = pytest.mark.skipif(not ICAPD or not os.path.exists('/proc/self/status'), reason='BERGFRIED_ICAPD missing')
LEAK = b'DE89 3704 0044 0532 0130 00 '


class Service:
    def __init__(self, folder, limit=20, required=False):
        self.port, self.folder = _free_port(), folder
        (folder / 'dlp.json').write_text(json.dumps({'limit': limit << 20, 'required': required, 'events': str(folder / 'events.jsonl'),
                                                     'rules': [{'name': 'Bank', 'block': True, 'kinds': ['iban', 'card', 'secret'], 'count': 1}]}))
        (folder / 'icapd.json').write_text(json.dumps({'listen': '127.0.0.1:%d' % self.port, 'token': 'test', 'dlp': str(folder / 'dlp.json'),
                                                       'stats': str(folder / 'stats.json')}))
        self.process = subprocess.Popen([ICAPD, '-c', str(folder / 'icapd.json')], stdout=subprocess.DEVNULL)
        assert _wait(lambda: self.status('Vm') and self.connects())

    def connects(self):
        try:
            socket.create_connection(('127.0.0.1', self.port), 1).close()
            return True
        except OSError:
            return False

    def status(self, name):
        """ in MB, or a number """
        with open('/proc/%d/status' % self.process.pid) as handle:
            for line in handle:
                if line.startswith(name):
                    parts = line.split()
                    return int(parts[1]) // (1024 if parts[-1] == 'kB' else 1)

    def stats(self):
        """ written every 30 seconds """
        with open(self.folder / 'stats.json') as handle:
            return json.load(handle)['dlp']

    def open(self, client):
        connection = socket.create_connection(('127.0.0.1', self.port), 60)
        head = b'POST https://up.example/file HTTP/1.1\r\nHost: up.example\r\nContent-Type: application/octet-stream\r\n\r\n'
        connection.sendall(b'REQMOD icap://127.0.0.1/data-request ICAP/1.0\r\nHost: x\r\nX-Client-IP: %s\r\nEncapsulated: req-hdr=0, req-body=%d\r\n\r\n'
                           % (client.encode(), len(head)) + head)
        return connection

    def upload(self, client, body):
        """ :return: (blocked, bytes that go on to the server, seconds) """
        started = time.time()
        connection = self.open(client)
        try:
            sender = threading.Thread(target=lambda: connection.sendall(b'%x\r\n' % len(body) + body + b'\r\n0\r\n\r\n'))
            sender.start()
            reader = connection.makefile('rb')
            line = reader.readline()
            assert line.startswith(b'ICAP/1.0 200'), line
            sizes = {}
            while True:
                line = reader.readline().strip()
                if not line:
                    break
                if line.lower().startswith(b'encapsulated:'):
                    sizes = dict(x.strip().split(b'=') for x in line.split(b':', 1)[1].split(b','))
            first = reader.readline()
            rest = int(sizes.get(b'req-body') or sizes.get(b'res-body') or sizes[b'null-body']) - len(first)
            reader.read(rest)
            total = 0
            while b'null-body' not in sizes:
                size = int(reader.readline(), 16)
                reader.read(size + 2)
                total += size
                if not size:
                    break
            sender.join()
            return b' 403 ' in first, total, time.time() - started
        finally:
            connection.close()


@pytest.fixture()
def service(tmp_path):
    running = []

    def start(**settings):
        running.append(Service(tmp_path, **settings))
        return running[-1]
    yield start
    for x in running:
        x.process.kill()
        x.process.wait()


def together(calls):
    result = [None] * len(calls)

    def one(i, call):
        try:
            result[i] = call()
        except Exception as exc:
            result[i] = exc
    threads = [threading.Thread(target=one, args=x) for x in enumerate(calls)]
    for x in threads:
        x.start()
    for x in threads:
        x.join()
    return result


def test_hundreds_of_uploads(service):
    """ 300 devices upload 3 MB at the same time: nothing is missed, and the memory stays within its limit """
    s = service()
    clean = (b'nothing special in this line, only words and 12345\n' * 70000)[:3 << 20]
    bad = clean[:-100] + b'\n' + LEAK + clean[-70:]
    result = together([lambda i=i: s.upload('10.0.%d.%d' % (i // 200, i % 200 + 1), bad if i % 3 == 0 else clean) for i in range(300)])
    assert not [x for x in result if isinstance(x, Exception)], result
    wrong = [i for i, x in enumerate(result) if x[0] != (i % 3 == 0) or (not x[0] and x[1] != len(clean))]
    peak = s.status('VmHWM')
    print('300 uploads of 3 MB: slowest %.1f s, most memory %d MB' % (max(x[2] for x in result), peak))
    # what has waited too long passes unchecked and is counted
    assert _wait(lambda: s.stats()['uploads'] == 300, 40)
    assert len(wrong) <= s.stats()['unchecked'], wrong
    assert peak < 900
    assert s.status('Threads') < 20 and s.process.poll() is None


def test_one_client_can_not_take_everything(service):
    """ somebody holds as many uploads open as he likes, the others are still checked """
    s = service()
    piece = b'%x\r\n' % (1 << 20) + b'a' * (1 << 20) + b'\r\n'
    hog = []
    for _ in range(40):
        connection = s.open('10.9.9.9')
        connection.settimeout(0.3)
        try:
            for _ in range(8):
                connection.sendall(piece)
        except OSError:
            pass
        hog.append(connection)
    time.sleep(1)
    result = together([lambda i=i: s.upload('10.0.0.%d' % (i + 1), b'x ' * 500000 + LEAK) for i in range(20)])
    assert all(x[0] for x in result), result
    assert max(x[2] for x in result) < 8
    assert s.status('VmRSS') < 700
    for x in hog:
        x.close()
    # cut off transfers give their memory back
    assert _wait(lambda: s.status('Threads') < 10, 30)
    assert _wait(lambda: s.stats()['held'] == 0, 40)


def test_exploding_archives(service):
    """ many at once, from several clients: unpacked is only a part, and only a few at a time """
    s = service()
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as z:
        for i in range(8):
            z.writestr('%d.txt' % i, b'0 1 2 3 4 5 6 7 8 9\n' * 5000000)
    result = together([lambda i=i: s.upload('10.0.0.%d' % (i % 8 + 1), data.getvalue()) for i in range(24)])
    assert all(not isinstance(x, Exception) for x in result), result
    print('24 archives of 800 MB: slowest %.1f s, most memory %d MB' % (max(x[2] for x in result), s.status('VmHWM')))
    assert s.status('VmHWM') < 1000 and s.process.poll() is None
    assert s.upload('10.0.0.1', LEAK)[0]


def test_too_much_with_required(service):
    """ block what can not be checked: nothing of it leaves """
    s = service(limit=1, required=True)
    assert s.upload('10.0.0.1', b'a' * (3 << 20))[:1] == (True,)
    assert s.upload('10.0.0.1', b'a' * 1000)[:2] == (False, 1000)
