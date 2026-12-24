"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    One firewall downloads the lists, the others get them
"""
import base64
import hashlib
import json
import os
import sys
import time
import zlib

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried-webfilter', 'src', 'opnsense', 'scripts', 'bergfried', 'lib', 'providers'))
import webfilter_lists  # noqa: E402
from lib.share import Shared, give, serve  # noqa: E402

LIST = b'evil.example\nworse.example\n'


@pytest.fixture
def pair(tmp_path, monkeypatch):
    class Pair:
        source, asked, wire = {'x': LIST, 'net': b'8.8.8.0/24\n'}, [], []

        def store(self, who):
            return webfilter_lists.ListStore(str(tmp_path / who), 'threat', webfilter_lists.THREAT_INTERVAL)

        def load(self, who, name='x', kind='domain'):
            before = len(self.asked)
            self.store(who).refresh(name, 'https://%s/%s' % (who, name), kind=kind)
            return len(self.asked) > before

        def give(self, a='main', b='branch'):
            def ask(command, data):
                self.wire.append(command)
                return json.loads(json.dumps(serve(Shared(str(tmp_path / b)), command, json.loads(json.dumps(data)))))
            return give(Shared(str(tmp_path / a)), ask)

        def older(self, who, hours, name='x'):
            store = self.store(who)
            meta = store.meta(name)
            store._save_meta(name, dict(meta, last_success=meta['last_success'] - hours * 3600))
    result = Pair()

    def fetch(url, last_modified=None):
        result.asked.append(url)
        return 200, result.source[url.rsplit('/', 1)[1]], None
    monkeypatch.setattr(webfilter_lists, 'fetch', fetch)
    return result


def test_only_one_asks(pair):
    # both start on their own
    assert pair.load('main') and pair.load('branch')
    pair.older('branch', 1)
    # the same content: only the message that it is still up to date
    assert pair.give() == 0 and pair.wire == ['offer'] and pair.store('branch').meta('x')['shared']
    pair.older('main', 4)
    pair.older('branch', 4)
    pair.source['x'] = LIST + b'new.example\n'
    # after four hours only the central firewall asks
    assert pair.load('main') and not pair.load('branch')
    assert pair.give() == 1 and open(pair.store('branch').path('x')).read() == 'evil.example\nnew.example\nworse.example\n'
    assert pair.store('branch').domain_file('x')['version'] == pair.store('main').domain_file('x')['version']
    # it is away: from five hours on the other one asks itself, and then every four hours
    pair.older('branch', 4.5)
    assert not pair.load('branch')
    pair.older('branch', 0.6)
    assert pair.load('branch') and not pair.store('branch').meta('x')['shared']
    pair.older('branch', 4)
    assert pair.load('branch')
    # it is back with something older: not taken. And then with something newer
    pair.older('main', 1)
    assert pair.give() == 0 and not pair.store('branch').meta('x')['shared']


def test_what_is_given(pair):
    pair.load('main')
    pair.load('main', 'net', 'ip')
    # not in use there
    assert pair.give() == 0
    pair.source = {'x': b'other.example\n', 'net': b'9.9.9.0/24\n'}
    pair.load('branch')
    pair.load('branch', 'net', 'ip')
    pair.older('branch', 1)
    pair.older('branch', 1, 'net')
    assert pair.give() == 2 and open(pair.store('branch').path('net')).read() == '8.8.8.0/24\n'
    # single addresses, os-bergfried-htmlfilter
    rules = b'||github.com/evil/a^$all\n||whole.example^$all\n||bit.ly/x^$all\n'
    pair.source['links'] = rules
    for who in ('main', 'branch'):
        pair.store(who).refresh('links', 'https://%s/links' % who, webfilter_lists.parse_links, 'link')
        pair.source['links'] = b'||bit.ly/old^$all\n'
    pair.older('branch', 1, 'links')
    assert pair.give() == 1 and open(pair.store('branch').path('links')).read() == 'bit.ly/x\ngithub.com/evil/a\n'
    # what came from another firewall is not passed on
    assert pair.give('branch', 'third') == 0


def test_what_is_refused(pair, tmp_path):
    pair.source['x'] = ''.join('h%d.example\n' % i for i in range(3000)).encode()
    pair.load('branch')
    shared = Shared(str(tmp_path / 'branch'))

    def item(text, **more):
        return dict({'name': 'threat/x', 'digest': hashlib.sha256(text).hexdigest(), 'time': time.time(), 'data': base64.b64encode(zlib.compress(text)).decode()}, **more)
    assert 'only 2 of 3000' in shared.put(item(LIST))
    assert shared.put(item(LIST, digest='x')) == shared.put(item(LIST, data='x')) == shared.put({'name': 'threat/x'}) == 'damaged'
    for name in ('../../x', 'threat/none', 'threat/../x', None):
        assert shared.put(item(LIST, name=name)) == 'not in use here'
    for text in (b'<html>\n' * 2000, b'a.example\n192.168.0.0/16\n', b'0.0.0.0/0\n', b'', b'github.com/\n', b'github.com/x\na.example\n', b'/x\n'):
        assert 'something else' in shared.put(item(text))
    assert len(open(pair.store('branch').path('x')).read().split()) == 3000
    assert shared.answer({'threat/x': 5, '../x': {'time': 1}, 'threat/y': {'time': time.time()}}) == [] and shared.answer(None) == []
    # in the future: not newer than now
    shared.answer({'threat/x': {'time': time.time() + 1e6, 'digest': shared.meta('threat/x')['digest']}})
    assert shared.meta('threat/x')['last_success'] <= time.time()
    waits = []
    serve(shared, 'put', item(LIST, last=True), waits.append)
    assert len(waits) == 1 and 0 <= waits[0] <= 90
