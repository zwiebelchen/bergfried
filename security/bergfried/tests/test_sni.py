"""
Tests for the TLS/QUIC layer (Suricata rules on SNI).
"""
import os
import re
import shutil
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib.compiler import compile_policy  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.backends import sni  # noqa: E402
from test_compiler import render  # noqa: E402

CONFIG = """
<opnsense>
<OPNsense>
  <IDS><general><enabled>1</enabled><mode>netmap</mode><interfaces>lan</interfaces></general></IDS>
  <Bergfried>
  <general><enabled>1</enabled><sni_layer>1</sni_layer><allowlist>ok.example.com</allowlist></general>
  <objects>
    <object uuid="eeeeeeee-0000-0000-0000-000000000001">
      <enabled>1</enabled><name>Video</name><domains>*.video.example,exact.example.org</domains>
    </object>
  </objects>
  <policies>
    <policy uuid="ffffffff-0000-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan,opt1</interfaces><ipprotocol>inet46</ipprotocol><network>10.1.0.0/16</network>
      <selectors>custom:eeeeeeee-0000-0000-0000-000000000001</selectors><description>No "video"; please</description>
    </policy>
  </policies>
  </Bergfried>
</OPNsense></opnsense>
"""


def compile_sni(tmp_path, xml=CONFIG):
    rules = tmp_path / 'bergfried.rules'
    os.environ['BERGFRIED_SURICATA_RULES'] = str(rules)
    try:
        status, _ = compile_policy(render(tmp_path, xml), str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
    finally:
        del os.environ['BERGFRIED_SURICATA_RULES']
    return status, rules


def test_rules(tmp_path):
    status, rules = compile_sni(tmp_path)
    lines = [x for x in rules.read_text().split('\n') if x and not x.startswith('#')]
    assert len(lines) == 6  # 2 blocked domains, each for tls, quic and http; nobody blocks the allowed one
    assert not any(x.startswith('pass') or 'ok.example.com' in x for x in lines)
    assert ('drop tls [10.1.0.0/16] any -> any any (msg:"Bergfried: No \'video\', please *.video.example"; '
            'tls.sni; pcrexform:"^(.+?)\\.?$"; dotprefix; content:".video.example"; endswith; nocase;') in '\n'.join(lines)
    assert any(x.startswith('drop quic [10.1.0.0/16]') and 'content:"exact.example.org"' in x
               for x in lines)
    sids = [int(re.search(r'sid:(\d+);', x).group(1)) for x in lines]
    assert len(set(sids)) == len(sids) and all(3000000000 <= s < 4294967295 for s in sids)

    item = list(status['policies'].values())[0]
    assert item['layers'] == ['dns', 'sni']
    assert any('does not inspect interface(s) opt1' in w for w in item['warnings'])
    assert status['sni_changed'] is True


def test_stable_and_disable(tmp_path):
    _, rules = compile_sni(tmp_path)
    first = rules.read_text()
    status, _ = compile_sni(tmp_path)
    assert status['sni_changed'] is False and rules.read_text() == first   # stable sids
    status, _ = compile_sni(tmp_path, CONFIG.replace('<sni_layer>1</sni_layer>', '<sni_layer>0</sni_layer>'))
    assert status['sni_changed'] is True
    assert [x for x in rules.read_text().split('\n') if x and not x.startswith('#')] == []


def test_ids_disabled_warning(tmp_path):
    status, _ = compile_sni(tmp_path, CONFIG.replace('<enabled>1</enabled><mode>netmap</mode>',
                                                     '<enabled>0</enabled><mode>netmap</mode>'))
    item = list(status['policies'].values())[0]
    assert any('Suricata is disabled' in w for w in item['warnings'])


def test_suricata_accepts_rules(tmp_path):
    """ load the generated rules into a real Suricata when available (CI installs it) """
    import shutil
    import subprocess
    import pytest
    if shutil.which('suricata') is None:
        pytest.skip('suricata not installed')
    compile_sni(tmp_path)
    (tmp_path / 'suricata.yaml').write_text(
        '%%YAML 1.1\n---\nvars:\n  address-groups:\n    HOME_NET: "[10.0.0.0/8]"\n    EXTERNAL_NET: "any"\n'
        'default-rule-path: %s\nrule-files:\n  - bergfried.rules\napp-layer:\n  protocols:\n'
        '    tls:\n      enabled: yes\n    quic:\n      enabled: yes\n' % tmp_path)
    result = subprocess.run(['suricata', '-T', '-c', str(tmp_path / 'suricata.yaml'), '-l', str(tmp_path)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


# ---------------------------------------------------------------- large lists: datasets

BIG = """
<opnsense>
<OPNsense>
  <IDS><general><enabled>1</enabled><mode>netmap</mode><interfaces>lan</interfaces></general></IDS>
  <Bergfried>
  <general><enabled>1</enabled><sni_layer>1</sni_layer></general>
  <objects>
    <object uuid="eeeeeeee-0000-0000-0000-000000000002">
      <enabled>1</enabled><name>Big</name><domains>%s</domains>
    </object>
  </objects>
  <policies>
    <policy uuid="ffffffff-0000-0000-0000-000000000002">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>any</network>
      <selectors>custom:eeeeeeee-0000-0000-0000-000000000002</selectors><description>Big list</description>
    </policy>
  </policies>
  </Bergfried>
</OPNsense></opnsense>
"""
BIG_DOMAINS = ['*.tracker%d.example' % i for i in range(400)] + ['exact%d.example.org' % i for i in range(400)]


def test_datasets_for_large_lists(tmp_path):
    import base64
    status, rules = compile_sni(tmp_path, BIG % ','.join(BIG_DOMAINS))
    lines = [x for x in rules.read_text().split('\n') if x and not x.startswith('#')]
    # exact: 1 lookup, wildcard: name + MAX_DEPTH parents; each for tls, quic and http
    from lib.backends.sni import MAX_DEPTH
    assert len(lines) == 3 * (1 + 1 + MAX_DEPTH)
    assert all('dataset:isset,bf_ffffffff0000_' in x and 'to_lowercase;' in x for x in lines)
    files = sorted(tmp_path.glob('bergfried-*.lst'))
    assert len(files) == 2
    names = {base64.b64decode(x).decode() for f in files for x in f.read_text().split()}
    assert 'tracker7.example' in names and 'exact7.example.org' in names and len(names) == 800
    item = status['policies']['ffffffff-0000-0000-0000-000000000002']
    assert item['entries'] == 800 and 'sni' in item['layers']
    # unchanged: same files, nothing to reload; changed list: new dataset, old file removed
    assert compile_sni(tmp_path, BIG % ','.join(BIG_DOMAINS))[0]['sni_changed'] is False
    compile_sni(tmp_path, BIG % ','.join(BIG_DOMAINS + ['new.example']))
    assert len(list(tmp_path.glob('bergfried-*.lst'))) == 2
    assert not any(f.exists() for f in files if 'e_' in f.name)   # exact list changed
    # beyond the memory limit: DNS only, with a warning
    xml = (BIG % ','.join(BIG_DOMAINS)).replace('<sni_layer>1</sni_layer>',
                                                '<sni_layer>1</sni_layer><sni_max_names>10000</sni_max_names>')
    import lib.backends.sni as sni
    old, sni.DATASET_THRESHOLD = sni.DATASET_THRESHOLD, 5
    try:
        status, _ = compile_sni(tmp_path, xml.replace(','.join(BIG_DOMAINS), ','.join(
            ['*.n%d.example' % i for i in range(10001)])))
    finally:
        sni.DATASET_THRESHOLD = old
    assert any('only enforced by DNS' in w for w in status['policies']['ffffffff-0000-0000-0000-000000000002']['warnings'])


def _client_hello(server_name):
    """ the TLS ClientHello a client sends for this server name """
    import ssl
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=server_name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def _pcap(path, hellos):
    """ one TCP connection per ClientHello: handshake and the first data packet """
    import struct

    def checksum(data):
        if len(data) % 2:
            data += b'\0'
        total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
        total = (total >> 16) + (total & 0xffff)
        return ~(total + (total >> 16)) & 0xffff

    def packet(src, dst, sport, dport, seq, ack, flags, payload=b''):
        tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
        pseudo = struct.pack('!4s4sBBH', bytes(src), bytes(dst), 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, bytes(src), bytes(dst))
        ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
        return b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00' + ip + tcp

    client, server = [10, 1, 0, 5], [192, 0, 2, 10]
    frames = []
    for i, hello in enumerate(hellos):
        sport = 40000 + i
        frames += [packet(client, server, sport, 443, 1000, 0, 0x02),
                   packet(server, client, 443, sport, 5000, 1001, 0x12),
                   packet(client, server, sport, 443, 1001, 5001, 0x10),
                   packet(client, server, sport, 443, 1001, 5001, 0x18, hello),
                   packet(server, client, 443, sport, 5001, 1001 + len(hello), 0x10)]
    with open(path, 'wb') as handle:
        handle.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for n, frame in enumerate(frames):
            handle.write(struct.pack('<IIII', 1766390000 + n, 0, len(frame), len(frame)) + frame)


def test_suricata_finds_names_in_datasets(tmp_path):
    """ real Suricata, real ClientHellos: exact names, *.domain with deep subdomains, nothing else """
    import json
    import shutil
    import subprocess
    import pytest
    if shutil.which('suricata') is None:
        pytest.skip('suricata not installed')
    compile_sni(tmp_path, BIG % ','.join(BIG_DOMAINS))
    tests = {'exact7.example.org': True, 'www.exact7.example.org': False, 'tracker3.example': True,
             'a.b.c.d.cdn.Tracker12.example': True, 'exact8.example.org.': True, 'cdn.tracker5.example.': True, 'www.exact7.example.org.': False, 'tracker3.example.net': False, 'harmless.example': False}
    hits = _suricata(tmp_path, tests)
    assert hits == {x.lower() for x, blocked in tests.items() if blocked}


@pytest.mark.parametrize('large', [False, True])
def test_names_in_http(tmp_path, monkeypatch, large):
    """ real Suricata: the host of a request without encryption, for clients that know the address already """
    if shutil.which('suricata') is None:
        pytest.skip('suricata not installed')
    if large:
        monkeypatch.setattr(sni, 'DATASET_THRESHOLD', 1)
    compile_sni(tmp_path, CONFIG.replace('*.video.example,', '*.Video.example,').replace('<allowlist>ok.example.com', '<allowlist>ok.video.example'))
    head = 'GET %s HTTP/1.1\r\n%s\r\n\r\n'
    requests = {'www.video.example': head % ('/', 'Host: www.video.example'), 'a.video.example': head % ('/', 'hOsT:A.VIDEO.example.:80'),
                'b.video.example': head % ('http://b.video.example/', 'Host: harmless.example'), 'ok.video.example': head % ('/', 'Host: ok.video.example'),
                'harmless.example': head % ('/www.video.example', 'Host: harmless.example\r\nReferer: http://www.video.example/'), 'exact.example.org': head % ('/', 'Host: exact.example.org')}
    assert _suricata(tmp_path, [x.encode() for x in requests.values()]) == {'www.video.example', 'a.video.example.', 'b.video.example', 'exact.example.org'}


def _suricata(tmp_path, names, more=''):
    """ :return: names in alerts of the rules, "ips:<name>" for those of the additional rules """
    import json
    import subprocess
    (tmp_path / 'more.rules').write_text(more + '\n')
    (tmp_path / 'suricata.yaml').write_text(
        '%%YAML 1.1\n---\nvars:\n  address-groups:\n    HOME_NET: "[10.0.0.0/8]"\n    EXTERNAL_NET: "any"\n'
        'default-rule-path: %s\nrule-files:\n  - bergfried.rules\n  - more.rules\napp-layer:\n  protocols:\n'
        '    tls:\n      enabled: yes\n      detection-ports:\n        dp: 443\n    http:\n      enabled: yes\n'
        'outputs:\n  - eve-log:\n      enabled: yes\n      filename: eve.json\n      types:\n        - alert\n'
        % tmp_path)
    _pcap(tmp_path / 'test.pcap', [x if isinstance(x, bytes) else _client_hello(x) for x in names])
    result = subprocess.run(['suricata', '-c', str(tmp_path / 'suricata.yaml'), '-k', 'none', '-r',
                             str(tmp_path / 'test.pcap'), '-l', str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    hits = set()
    for line in (tmp_path / 'eve.json').read_text().splitlines():
        event = json.loads(line)
        if event.get('event_type') == 'alert':
            hits.add(('' if event['alert']['signature'].startswith('Bergfried') else 'ips:') + (event['tls']['sni'] if 'tls' in event else event['http']['hostname']).lower())
    return hits


@pytest.mark.parametrize('large', [False, True])
def test_allowed_is_not_harmless(tmp_path, monkeypatch, large):
    """ real Suricata: allowed names are not blocked, but the intrusion detection still looks at them """
    if shutil.which('suricata') is None:
        pytest.skip('suricata not installed')
    if large:
        monkeypatch.setattr(sni, 'DATASET_THRESHOLD', 1)
    xml = CONFIG.replace('*.video.example,exact.example.org', '*.video.example,exact.example.org,free.example.org').replace(
        '<allowlist>ok.example.com', '<allowlist>ok.video.example,*.good.video.example,free.example.org,other.example')
    _, rules = compile_sni(tmp_path, xml)
    assert 'pass ' not in rules.read_text()
    names = ['www.video.example', 'video.example', 'exact.example.org', 'ok.video.example', 'x.ok.video.example', 'notok.video.example',
             'a.b.Good.video.example', 'good.video.example', 'verygood.video.example', 'free.example.org', 'harmless.example']
    found = _suricata(tmp_path, names, 'alert tls any any -> any any (msg:"IPS"; tls.sni; content:"example"; nocase; sid:1; rev:1;)')
    assert {x for x in found if x.startswith('ips:')} == {'ips:' + x.lower() for x in names}
    assert {x for x in found if not x.startswith('ips:')} == {
        'www.video.example', 'video.example', 'exact.example.org', 'x.ok.video.example', 'notok.video.example', 'verygood.video.example'}


def test_areas():
    nets = sni._networks

    def text(result):
        return [(sni._source(a, b), names) for a, b, names in result]
    assert text(sni._areas(nets(None), ['a'], [])) == [('any', ['a'])]
    assert text(sni._areas(nets(None), [], [(nets(['10.0.0.0/24']), ['b'])])) == [('[0.0.0.0/0,::/0,!10.0.0.0/24]', []), ('[10.0.0.0/24]', ['b'])]
    # the policy blocks only a part of the clients for whom it is allowed, or others
    assert text(sni._areas(nets(['10.0.0.8/29']), [], [(nets(['10.0.0.0/24']), ['b'])])) == [('[10.0.0.8/29]', ['b'])]
    assert text(sni._areas(nets(['10.1.0.0/24']), [], [(nets(['10.0.0.0/24']), ['b'])])) == [('[10.1.0.0/24]', [])]
    # two policies for overlapping clients
    assert text(sni._areas(nets(['10.0.0.0/8']), ['a'], [(nets(['10.0.0.0/24']), ['b']), (nets(['10.0.0.5/32', '10.9.0.1/32']), ['c'])])) == [
        ('[10.0.0.0/8,!10.0.0.0/24,!10.9.0.1/32]', ['a']), ('[10.9.0.1/32]', ['a', 'c']),
        ('[10.0.0.0/24,!10.0.0.5/32]', ['a', 'b']), ('[10.0.0.5/32]', ['a', 'b', 'c'])]
    # both halves are taken away
    assert text(sni._areas(nets(['10.0.0.0/24']), [], [(nets(['10.0.0.0/25', '10.0.0.128/25']), ['b'])])) == [('[10.0.0.0/25,10.0.0.128/25]', ['b'])]


def test_covers():
    for wide, entry, expected in (('*.a.b', 'a.b', True), ('*.a.b', '*.a.b', True), ('*.a.b', 'x.a.b', True), ('*.a.b', 'xa.b', False),
                                  ('a.b', '*.a.b', False), ('a.b', 'a.b', True), ('a.b', 'x.a.b', False)):
        assert sni._covers(wide, entry) is expected, (wide, entry)
    index = sni._Index(['*.a.b', 'c.d.e'])
    assert index.relevant(['a.b', '*.b', 'x.y.a.b', '*.d.e', 'd.e', 'c.d.e', 'x.c.d.e', 'z']) == ['a.b', '*.b', 'x.y.a.b', '*.d.e', 'c.d.e']
