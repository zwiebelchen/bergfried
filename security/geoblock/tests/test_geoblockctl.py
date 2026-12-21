"""
Tests for geoblockctl.py, run with:
    python3 -m pytest security/geoblock/tests
Everything runs in a temporary directory with a fake pfctl and fake downloads.
"""
import importlib.util
import io
import json
import os
import tarfile
import time

import pytest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      '..', 'src', 'opnsense', 'scripts', 'OPNsense', 'GeoBlock', 'geoblockctl.py')

CONFIG = """[general]
enabled=1
source=ipdeny
update_interval=24
stats_enabled=1
stats_retention=30

[list:aaaa]
name=allow_dach
enabled=1
countries=DE,AT,CH
proto=IPv4,IPv6

[list:bbbb]
name=off
enabled=0
countries=CN
proto=IPv4
"""


def make_archive(proto):
    """ fake ipdeny archive with 200 countries, DE and CN get known networks """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        for i in range(200):
            cc = chr(65 + i // 26) + chr(65 + i % 26)
            if proto == 'IPv4':
                nets = ['%d.%d.0.0/16' % (20 + i // 200, i % 250), '%d.%d.1.0/24' % (20 + i // 200, i % 250)]
            else:
                nets = ['2a%02x:%x::/32' % (i % 256, i)]
            if cc == 'DE':
                nets += ['85.0.0.0/8'] if proto == 'IPv4' else ['2003::/19']
            if cc == 'CN':
                nets += ['77.239.124.0/24'] if proto == 'IPv4' else []
            data = ('\n'.join(nets) + '\n').encode()
            info = tarfile.TarInfo('%s.zone' % cc.lower())
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture
def env(tmp_path, monkeypatch):
    work = str(tmp_path)
    for name in ('db', 'log', 'bin', 'etc'):
        os.makedirs(os.path.join(work, name))
    pfctl = os.path.join(work, 'bin', 'pfctl')
    with open(pfctl, 'w') as handle:
        handle.write('#!/bin/sh\necho "pfctl $*" >> "$(dirname $0)/../pfctl.log"\n'
                     'case "$*" in *"-sT"*) echo "__geoblock_old"; echo "bogons";; esac\nexit 0\n')
    os.chmod(pfctl, 0o755)
    with open(os.path.join(work, 'etc', 'geoblock.conf'), 'w') as handle:
        handle.write(CONFIG)
    monkeypatch.setenv('GEOBLOCK_CONFIG', os.path.join(work, 'etc', 'geoblock.conf'))
    monkeypatch.setenv('GEOBLOCK_DBDIR', os.path.join(work, 'db'))
    monkeypatch.setenv('GEOBLOCK_LOGDIR', os.path.join(work, 'log'))
    monkeypatch.setenv('GEOBLOCK_PFCTL', pfctl)
    spec = importlib.util.spec_from_file_location('geoblockctl', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.REQUEST_PAUSE = 0
    calls = []

    def fake_fetch(url, last_modified=None):
        calls.append((url, last_modified))
        return 200, make_archive('IPv6' if 'ipv6' in url else 'IPv4'), 'Mon, 21 Dec 2026 10:00:00 GMT'

    module.fetch = fake_fetch
    return {'g': module, 'work': work, 'calls': calls}


def test_update_respects_24h(env):
    g, calls = env['g'], env['calls']
    settings = g.Settings()
    assert settings.update_interval == 24 * 3600
    assert [x['name'] for x in settings.lists] == ['allow_dach', 'off']

    assert g.cmd_update(settings)['downloaded'] is True
    assert len(calls) == 2  # two archives, IPv4 + IPv6
    assert 'skipped' in g.cmd_update(settings)['message']
    assert 'skipped' in g.cmd_update(settings, force=True)['message']  # also when forced
    assert len(calls) == 2

    # 25 hours later the server answers 304, If-Modified-Since must be sent
    state_file = os.path.join(env['work'], 'db', 'update_state.json')
    state = json.load(open(state_file))
    state['ipdeny']['last_success'] -= 25 * 3600
    state['ipdeny']['last_attempt'] -= 25 * 3600
    json.dump(state, open(state_file, 'w'))

    def fetch304(url, last_modified=None):
        calls.append((url, last_modified))
        return 304, None, last_modified
    g.fetch = fetch304
    assert g.cmd_update(settings)['message'] == 'not modified'
    assert len(calls) == 4
    assert calls[-1][1] == 'Mon, 21 Dec 2026 10:00:00 GMT'


def test_load_tables_and_lookup(env):
    g = env['g']
    settings = g.Settings()
    g.cmd_update(settings)
    result = g.cmd_load(settings)
    assert result['tables'] == {'__geoblock_allow_dach': {'entries': 8, 'loaded': True}}

    pfctl_log = open(os.path.join(env['work'], 'pfctl.log')).read()
    assert '-t __geoblock_allow_dach -T replace' in pfctl_log
    assert '-t __geoblock_old -T flush' in pfctl_log  # stale table of a removed list
    assert 'bogons -T flush' not in pfctl_log         # foreign tables stay untouched

    table = open(os.path.join(env['work'], 'db', 'tables', 'allow_dach.txt')).read().split()
    assert '85.0.0.0/8' in table and '2003::/19' in table

    lookup = g.Lookup('ipdeny')
    assert lookup.country('85.1.2.3') == 'DE'
    assert lookup.country('77.239.124.216') == 'CN'
    assert lookup.country('2003::1') == 'DE'
    assert lookup.country('192.168.1.1') is None  # private
    assert lookup.country('8.8.8.8') == '??'      # unknown


def test_collect_and_stats(env):
    g = env['g']
    settings = g.Settings()
    g.cmd_update(settings)
    t0 = time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - 120))

    def l4(action, src, iface='vtnet0'):
        return ('<134>1 %s+01:00 fw.local filterlog 123 - [meta sequenceId="1"] 96,,,abc,%s,match,%s,in,4,0x0,,'
                '64,0,0,DF,6,tcp,60,%s,203.0.113.5,51234,22,0,S,1,,64240,,mss' % (t0, iface, action, src))

    def l6(action, src):
        return ('<134>1 %s+01:00 fw.local filterlog 123 - [meta sequenceId="1"] 96,,,abc,vtnet0,match,%s,in,6,'
                '0x00,0x00000,64,tcp,6,40,%s,2001:db8::1,51234,22,0,S,1,,64240,,mss' % (t0, action, src))

    lines = [l4('block', '77.239.124.216')] * 5 + [l4('pass', '85.1.2.3')] * 3 + [l4('block', '192.168.1.5')]
    lines += [l6('block', '2003::5')] * 2 + [l4('block', '8.8.8.8', 'igb1')]
    logfile = os.path.join(env['work'], 'log', 'filter_%s.log' % time.strftime('%Y%m%d'))
    open(logfile, 'w').write('\n'.join(lines) + '\n')

    assert g.cmd_collect(settings) == {'collected': 11}
    assert g.cmd_collect(settings) == {'collected': 0}  # nothing new
    # one new line plus an incomplete one that must wait for the next run
    open(logfile, 'a').write(l4('block', '77.239.124.1') + '\n' + l4('block', '77.239')[:30])
    assert g.cmd_collect(settings) == {'collected': 1}

    stats = g.cmd_stats(24, [], 'all')
    assert stats['countries']['CN'] == {'pass': 0, 'block': 6}
    assert stats['countries']['DE'] == {'pass': 3, 'block': 2}
    assert stats['totals'] == {'pass': 3, 'block': 9}
    assert stats['interfaces'] == ['igb1', 'vtnet0']
    assert g.cmd_stats(24, ['vtnet0'], 'block')['countries'] == {
        'CN': {'pass': 0, 'block': 6}, 'DE': {'pass': 0, 'block': 2}
    }

    status = g.cmd_status(settings)
    assert status['data_available'] is True
    assert status['countries_v4'] == 200
