"""
Tests for os-bergfried-dpi: providers dpi:/dpicat:, the DPI backend and,
when it is built, the daemon bergfried-dpid itself:

    make -C security/bergfried-dpi/contrib NDPI_PREFIX=...
    BERGFRIED_DPID=.../bergfried-dpid NDPI_TESTS=<nDPI>/tests/cfgs/default/pcap pytest

Needs the Bergfried core from the same repository (security/bergfried).
"""
import fcntl
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
DPI = os.path.join(HERE, '..', 'src', 'opnsense')
BERGFRIED = os.path.join(HERE, '..', '..', 'bergfried', 'src', 'opnsense')
sys.path.insert(0, os.path.join(BERGFRIED, 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'tests'))

import lib.providers  # noqa: E402
import lib.backends  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from test_compiler import render  # noqa: E402

DATA = os.path.join(DPI, 'data', 'bergfried')
DAEMON = os.environ.get('BERGFRIED_DPID') or shutil.which('bergfried-dpid') or \
    os.path.join(HERE, '..', 'contrib', 'bergfried-dpid')
HAVE_DAEMON = os.path.isfile(DAEMON) and os.access(DAEMON, os.X_OK)
PCAPS = os.environ.get('NDPI_TESTS', '')

POLICY = """
<opnsense>
<interfaces>
  <wan><if>vtnet0</if><ipaddr>dhcp</ipaddr></wan>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<OPNsense>
<Bergfried>
  <general><enabled>1</enabled></general>
  <policies>
    <policy uuid="eeeeeeee-0000-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>lan</network>
      <selectors>dpi:bittorrent,dpicat:vpn,dpi:doesnotexist</selectors><description>No P2P</description>
    </policy>
    <policy uuid="eeeeeeee-0000-0000-0000-000000000002">
      <enabled>1</enabled><sequence>20</sequence><action>pass</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>any</network>
      <selectors>dpi:ssh</selectors>
    </policy>
    <policy uuid="eeeeeeee-0000-0000-0000-000000000003">
      <enabled>1</enabled><sequence>30</sequence><action>reject</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet</ipprotocol><network>any</network>
      <selectors>dpi:tls</selectors>
    </policy>
  </policies>
</Bergfried>
<BergfriedDpi><enabled>1</enabled><license>lgpl</license><block_minutes>30</block_minutes></BergfriedDpi>
</OPNsense></opnsense>
"""


@pytest.fixture
def dpi(tmp_path, monkeypatch):
    """ install the plugin modules into the core packages for one test only """
    paths = [(lib.providers, os.path.join(DPI, 'scripts', 'bergfried', 'lib', 'providers')),
             (lib.backends, os.path.join(DPI, 'scripts', 'bergfried', 'lib', 'backends'))]
    for package, path in paths:
        package.__path__.append(path)
    monkeypatch.setenv('BERGFRIED_DPI_DATA', DATA)
    monkeypatch.setenv('BERGFRIED_DPID_CONF', str(tmp_path / 'dpid.conf'))
    monkeypatch.setenv('BERGFRIED_DPID_RC_CONF', str(tmp_path / 'rc.conf.d'))
    monkeypatch.setenv('BERGFRIED_DPID_RC', '')
    yield tmp_path
    for package, path in paths:
        package.__path__.remove(path)
    for name in ('lib.providers.dpi', 'lib.providers.dpicat', 'lib.backends.dpi'):
        sys.modules.pop(name, None)


def compile_xml(tmp_path, xml):
    policy_file = render(tmp_path, xml)
    with open(policy_file) as handle:
        interfaces = json.load(handle)['interfaces']
    return compile_policy(policy_file, str(tmp_path / 'state'), dns_resolver=NetworkResolver(interfaces))[0]


def test_catalogs():
    protocols = json.load(open(os.path.join(DATA, 'catalog', 'dpi.json')))
    categories = json.load(open(os.path.join(DATA, 'catalog', 'dpicat.json')))
    assert protocols['prefix'] == 'dpi' and categories['prefix'] == 'dpicat'
    for key in ('bittorrent', 'wireguard', 'openvpn', 'tor', 'anydesk', 'teamviewer', 'tls', 'quic'):
        assert key in protocols['items'], key
    assert 'vpn' in categories['items'] and 'download' in categories['items']
    for key in list(protocols['items']) + list(categories['items']):
        assert key == key.lower()


def test_dpi_policy(dpi):
    status = compile_xml(dpi, POLICY)
    block = status['policies']['eeeeeeee-0000-0000-0000-000000000001']
    assert block['layers'] == ['dpi']
    assert any('dpi:doesnotexist: unknown selector' in w for w in block['warnings'])
    passing = status['policies']['eeeeeeee-0000-0000-0000-000000000002']
    assert passing['layers'] == ['dpi']     # observed, not blocked
    tls = status['policies']['eeeeeeee-0000-0000-0000-000000000003']
    assert any('full nDPI mode' in w for w in tls['warnings'])
    assert status['changed'] == ['dpi']

    conf = (dpi / 'dpid.conf').read_text().splitlines()
    assert 'license lgpl' in conf and 'expire 1800' in conf
    assert 'interface vtnet1' in conf and 'interface vtnet0' not in conf
    assert 'exclude 192.168.40.0/24' in conf
    rules = [x.split() for x in conf if x.startswith('rule ')]
    assert len(rules) == 2
    assert [x.split()[3] for x in conf if x.startswith('watch ')] == ['ssh']
    assert rules[0][2] == '192.168.40.0/24' and rules[0][3] == 'bittorrent,cat:vpn'
    assert rules[1][2] == 'any' and rules[1][3] == 'tls'
    assert (dpi / 'rc.conf.d').read_text() == 'bergfried_dpid_enable="YES"\n'

    compiled = json.loads((dpi / 'state' / 'dpi_rules.json').read_text())
    first = compiled['rules'][0]
    assert first['table'] == rules[0][1] and first['table'].startswith('bergfried_dpi_')
    assert len(first['table']) <= 31
    assert first['rule']['from'] == 'lan' and first['rule']['to'] == '<%s>' % first['table']
    assert first['rule']['type'] == 'block' and first['rule']['interface'] == 'lan'
    assert compiled['rules'][1]['rule'] is None
    assert compiled['rules'][2]['rule']['type'] == 'reject'
    assert compiled['rules'][2]['rule']['from'] == ''

    # unchanged configuration: nothing to restart
    status = compile_xml(dpi, POLICY)
    assert status['changed'] == []


def test_steering(dpi):
    xml = POLICY.replace('<selectors>dpi:ssh</selectors>',
                         '<selectors>dpi:ssh</selectors><gateway>WAN2</gateway><shaper_down>pipe-1</shaper_down>')
    compile_xml(dpi, xml)
    kinds = [x.split()[0] for x in (dpi / 'dpid.conf').read_text().splitlines() if 'ssh' in x]
    assert kinds == ['steer-log']
    rule = json.loads((dpi / 'state' / 'dpi_rules.json').read_text())['rules'][1]['rule']
    assert rule['type'] == 'pass' and rule['gateway'] == 'WAN2' and rule['statetype'] == 'keep'
    assert rule['shaper1'] == rule['shaper2'] == 'pipe-1'


def test_dpi_disabled(dpi):
    xml = POLICY.replace('<BergfriedDpi><enabled>1</enabled>', '<BergfriedDpi><enabled>0</enabled>')
    status = compile_xml(dpi, xml)
    block = status['policies']['eeeeeeee-0000-0000-0000-000000000001']
    assert block['layers'] == []
    assert any('disabled' in w for w in block['warnings'])
    assert (dpi / 'rc.conf.d').read_text() == 'bergfried_dpid_enable="NO"\n'
    assert json.loads((dpi / 'state' / 'dpi_rules.json').read_text())['rules'] == []


def test_dpi_unused_creates_nothing(dpi):
    xml = POLICY.replace('dpi:bittorrent,dpicat:vpn,dpi:doesnotexist', 'custom:none') \
        .replace('<selectors>dpi:ssh</selectors>', '<selectors>custom:none</selectors>') \
        .replace('<selectors>dpi:tls</selectors>', '<selectors>custom:none</selectors>')
    status = compile_xml(dpi, xml)
    assert status['changed'] == []
    assert not (dpi / 'dpid.conf').exists()
    assert not (dpi / 'state' / 'dpi_rules.json').exists()


def test_in_path(dpi):
    compile_xml(dpi, POLICY)
    assert 'inline' not in (dpi / 'dpid.conf').read_text()
    compile_xml(dpi, POLICY.replace('<license>', '<in_path>1</in_path><license>'))
    assert 'inline 8021\n' in (dpi / 'dpid.conf').read_text() and 'closed' not in (dpi / 'dpid.conf').read_text()
    # blocked when the daemon fails: only in the data path, and only what it inspects
    closed = '<closed>lan,opt9</closed><license>'
    compile_xml(dpi, POLICY.replace('<license>', '<in_path>1</in_path>' + closed))
    lines = (dpi / 'dpid.conf').read_text().splitlines()
    found = [x.split()[1] for x in lines if x.startswith('closed ')]
    assert len(found) == 1 and 'interface %s' % found[0] in lines
    compile_xml(dpi, POLICY.replace('<license>', closed))
    assert 'closed' not in (dpi / 'dpid.conf').read_text()


def test_full_mode(dpi):
    xml = POLICY.replace('<license>lgpl</license>', '<license>full</license>')
    status = compile_xml(dpi, xml)
    tls = status['policies']['eeeeeeee-0000-0000-0000-000000000003']
    assert not any('full nDPI mode' in w for w in tls['warnings'])
    assert 'license full' in (dpi / 'dpid.conf').read_text().splitlines()


@pytest.mark.skipif(not HAVE_DAEMON, reason='bergfried-dpid not built')
def test_daemon_protocol_list_matches_catalog():
    for mode in ('lgpl', 'full'):
        data = json.loads(subprocess.run([DAEMON, '-l', mode], capture_output=True, text=True, check=True).stdout)
        assert data['license'] == mode
        names = set(x['name'].lower() for x in data['protocols'])
        catalog = json.load(open(os.path.join(DATA, 'catalog', 'dpi.json')))['items']
        missing = set(catalog) - names - {'unknown'}
        assert not missing, 'catalog out of date, run tools/gen_dpi_catalog.py: %s' % sorted(missing)[:10]


def run_pcap(tmp_path, pcap, lines, *options):
    conf = tmp_path / 'test.conf'
    conf.write_text('\n'.join(lines) + '\n')
    out = subprocess.run([DAEMON, '-c', str(conf), '-r', os.path.join(PCAPS, pcap), '-n', *options],
                         capture_output=True, text=True, check=True, timeout=120).stdout
    return out.splitlines()


@pytest.mark.skipif(not HAVE_DAEMON or not os.path.isdir(PCAPS), reason='bergfried-dpid or nDPI test captures missing')
def test_daemon_blocks_remote_side(tmp_path):
    out = run_pcap(tmp_path, 'wireguard.pcap', ['license lgpl', 'exclude 192.168.0.0/16', 'exclude 10.0.0.0/8',
                                                 'rule bergfried_dpi_0123456789abcdef any wireguard'])
    adds = [x for x in out if ' -T add ' in x]
    assert adds == ['DRYRUN /sbin/pfctl -t bergfried_dpi_0123456789abcdef -T add 139.162.192.157']
    assert 'DRYRUN /sbin/pfctl -k 192.168.0.14 -k 139.162.192.157' in out


@pytest.mark.skipif(not HAVE_DAEMON or not os.path.isdir(PCAPS), reason='bergfried-dpid or nDPI test captures missing')
def test_daemon_source_networks_and_categories(tmp_path):
    rule = 'rule bergfried_dpi_0123456789abcdef 192.168.1.0/24 cat:download'
    out = run_pcap(tmp_path, 'bittorrent.pcap', ['license lgpl', rule])
    adds = [x for x in out if ' -T add ' in x]
    assert len(adds) > 5
    assert not any(' 192.168.' in x for x in adds)
    # other source network: nothing blocked, but still recognised
    out = run_pcap(tmp_path, 'bittorrent.pcap', ['license lgpl', rule.replace('192.168.1.0/24', '10.0.0.0/8')])
    assert not [x for x in out if ' -T add ' in x]
    assert any('proto=unknown/bittorrent' in x for x in out)


@pytest.mark.skipif(not HAVE_DAEMON or not os.path.isdir(PCAPS), reason='bergfried-dpid or nDPI test captures missing')
def test_daemon_license_modes(tmp_path):
    rule = 'rule bergfried_dpi_0123456789abcdef any tls'
    lgpl = run_pcap(tmp_path, 'tls_verylong_certificate.pcap', ['license lgpl', rule])
    full = run_pcap(tmp_path, 'tls_verylong_certificate.pcap', ['license full', rule])
    # LGPL mode: no TLS dissector, only a guess by port, which never blocks
    assert not [x for x in lgpl if ' -T add ' in x]
    assert any('guessed' in x for x in lgpl if x.startswith('FLOW'))
    assert [x for x in full if ' -T add ' in x]


@pytest.mark.skipif(not HAVE_DAEMON or not os.path.isdir(PCAPS), reason='bergfried-dpid or nDPI test captures missing')
def test_daemon_watch_and_steer(tmp_path):
    base = ['license lgpl', 'exclude 192.168.0.0/16', 'exclude 10.0.0.0/8']
    out = run_pcap(tmp_path, 'wireguard.pcap', base + ['watch bergfried_dpi_0123456789abcdef any wireguard'])
    assert any('wireguard' in x for x in out) and not any('pfctl' in x for x in out)
    out = run_pcap(tmp_path, 'wireguard.pcap', base + ['steer bergfried_dpi_0123456789abcdef any wireguard'])
    assert any(' -T add 139.162.192.157' in x for x in out) and not any(' -k ' in x for x in out)
    # first match wins: observed traffic is not blocked by a later policy
    out = run_pcap(tmp_path, 'wireguard.pcap', base + ['watch bergfried_dpi_0123456789abcdef any wireguard',
                                                       'rule bergfried_dpi_fedcba9876543210 any wireguard'])
    assert not any('pfctl' in x for x in out)


@pytest.mark.skipif(not HAVE_DAEMON or not os.path.isdir(PCAPS), reason='bergfried-dpid or nDPI test captures missing')
def test_daemon_unknown(tmp_path):
    rule = 'rule bergfried_dpi_0123456789abcdef any unknown'
    # recognised traffic is never "unknown"
    assert not [x for x in run_pcap(tmp_path, 'wireguard.pcap', ['license lgpl', rule]) if 'pfctl' in x]
    # a connection with random content on an unusual port
    pcap = random_pcap(tmp_path, True)
    lines = run_pcap(tmp_path, pcap, ['license lgpl', rule, 'exclude 192.168.0.0/16'])
    assert [x for x in lines if ' -T add 203.0.113.9' in x], lines
    # the same without its beginning (daemon started later): nothing can be said about it
    lines = run_pcap(tmp_path, random_pcap(tmp_path, False), ['license lgpl', rule, 'exclude 192.168.0.0/16'])
    assert not [x for x in lines if 'pfctl' in x], lines


def dhcp_pcap(tmp_path, *requests):
    import struct
    data = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for mac, options, port in requests:
        bootp = struct.pack('>BBBB', 1, 1, 6, 0) + bytes(24) + bytes.fromhex(mac.replace(':', '')) + bytes(202) + b'\x63\x82\x53\x63' + options
        udp = struct.pack('>HHHH', 68, port, 8 + len(bootp), 0) + bootp
        frame = b'\xff' * 6 + bytes.fromhex(mac.replace(':', '')) + b'\x08\x00' + struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(4), b'\xff' * 4) + udp
        data += struct.pack('<IIII', 1700000000, 0, len(frame), len(frame)) + frame
    (tmp_path / 'dhcp.pcap').write_bytes(data)
    return str(tmp_path / 'dhcp.pcap')


@pytest.mark.skipif(not HAVE_DAEMON, reason='bergfried-dpid missing')
def test_daemon_dhcp(tmp_path):
    """ what devices say about themselves when they want an address """
    def option(number, value):
        return bytes([number, len(value)]) + value
    windows = option(53, b'\x01') + option(60, b'MSFT 5.0') + option(55, bytes([1, 3, 6, 15])) + b'\xff'
    pcap = dhcp_pcap(tmp_path, ('02:00:00:00:00:01', windows, 67), ('02:00:00:00:00:02', option(53, b'\x03') + option(60, b'a"]\n\xffb' + b'x' * 200) + b'\xff', 67),
                     # an answer, a length beyond the end, nothing of interest, another port
                     ('02:00:00:00:00:03', option(53, b'\x05') + option(60, b'x') + b'\xff', 67), ('02:00:00:00:00:04', option(53, b'\x01') + b'\x3c\xf0ab', 67),
                     ('02:00:00:00:00:05', option(53, b'\x01') + b'\xff', 67), ('02:00:00:00:00:06', windows, 68), ('02:00:00:00:00:07', b'\x3c', 67))
    lines = [x for x in run_pcap(tmp_path, pcap, ['license lgpl', 'rule bergfried_dpi_0123456789abcdef any wireguard']) if x.startswith('DHCP')]
    assert lines == ['DHCP 02:00:00:00:00:01 [MSFT 5.0] [1,3,6,15]', 'DHCP 02:00:00:00:00:02 [a"]  b%s] []' % ('x' * 57)]


def random_pcap(tmp_path, syn):
    import random
    import struct
    rnd = random.Random(1)
    data = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
    for i in range(-1 if syn else 0, 40):
        out = i % 2 == 0 or i < 0
        src, dst = (bytes([192, 168, 1, 5]), bytes([203, 0, 113, 9]))[::1 if out else -1]
        ports = (40000, 47811) if out else (47811, 40000)
        payload = bytes(rnd.randrange(1, 255) for _ in range(300)) if i >= 0 else b''
        tcp = struct.pack('>HHIIBBHHH', *ports, 1000 + 300 * (i // 2) if i >= 0 else 999, 5000, 0x50,
                          0x18 if i >= 0 else 0x02, 1000, 0, 0) + payload
        ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), i + 1, 0, 64, 6, 0, src, dst) + tcp
        data += struct.pack('<IIII', 1700000000 + i, 0, len(ip), len(ip)) + ip
    name = tmp_path / ('random%d.pcap' % syn)
    name.write_bytes(data)
    return str(name)


def checksum(data):
    total = sum(int.from_bytes(data[i:i + 2].ljust(2, b'\0'), 'big') for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total


@pytest.mark.skipif(not HAVE_DAEMON or not os.path.isdir(PCAPS), reason='bergfried-dpid or nDPI test captures missing')
def test_daemon_inline(tmp_path):
    base = ['license lgpl', 'exclude 192.168.0.0/16', 'exclude 10.0.0.0/8', 'inline 8021']
    rule = 'rule bergfried_dpi_0123456789abcdef any '
    # the connection is dropped, no address is blocked
    out = run_pcap(tmp_path, 'wireguard.pcap', base + [rule + 'wireguard'], '-i')
    assert not any('pfctl' in x for x in out)
    assert len([x for x in out if x.startswith('DROP')]) > 1
    # UDP has no reset
    assert all(x.strip() == 'DROP' for x in out if x.startswith('DROP'))
    # reported and steered traffic passes
    for kind in ('watch', 'pass', 'steer'):
        out = run_pcap(tmp_path, 'wireguard.pcap', base + [rule.replace('rule', kind, 1) + 'wireguard'], '-i')
        assert not [x for x in out if x.startswith('DROP')], kind
    # what is recognised as something else passes
    assert not [x for x in run_pcap(tmp_path, 'wireguard.pcap', base + [rule + 'bittorrent'], '-i') if 'DROP' in x]


@pytest.mark.skipif(not HAVE_DAEMON or not os.path.isdir(PCAPS), reason='bergfried-dpid or nDPI test captures missing')
def test_daemon_inline_reset(tmp_path):
    lines = ['license lgpl', 'exclude 192.168.0.0/16', 'inline 8021', 'rule bergfried_dpi_0123456789abcdef any unknown']
    out = [x.split()[1] for x in run_pcap(tmp_path, random_pcap(tmp_path, True), lines, '-i') if x.startswith('DROP')]
    # 41 packets, decided at the 32nd
    assert len(out) == 10
    for item in map(bytes.fromhex, out):
        assert len(item) == 40 and item[33] == 0x14
        assert checksum(item[:20]) == 0xffff
        assert checksum(item[12:20] + bytes([0, 6, 0, 20]) + item[20:]) == 0xffff
    # the 32nd packet comes from the client (number 30 with 300 bytes): the answer goes to it
    first = bytes.fromhex(out[0])
    assert first[12:16] == bytes([203, 0, 113, 9]) and first[16:20] == bytes([192, 168, 1, 5])
    assert int.from_bytes(first[24:28], 'big') == 5000
    assert int.from_bytes(first[28:32], 'big') == 1000 + 300 * 15 + 300


@pytest.mark.skipif(not HAVE_DAEMON or os.geteuid() != 0 or not os.path.exists('/dev/net/tun'), reason='needs bergfried-dpid, root and tap interfaces')
def test_daemon_probe_and_lost_interface(tmp_path):
    """ it checks itself, and a VPN interface that comes back is watched again """
    def tap():
        fd = os.open('/dev/net/tun', os.O_RDWR)
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH22x', b'bfdpi0', 0x1002))       # TUNSETIFF, tap without header
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            fcntl.ioctl(sock, 0x8914, struct.pack('16sH22x', b'bfdpi0', 1))
        return fd

    def wait(condition, seconds=25):
        for _ in range(seconds * 5):
            try:
                stats = json.loads((tmp_path / 'stats.json').read_text())
                if condition(stats):
                    return stats
            except (OSError, ValueError):
                pass
            time.sleep(0.2)
        raise AssertionError((tmp_path / 'stats.json').read_text())
    def processes():
        """ user of every process of the daemon, the helper is the child of the inspection """
        found = {}
        for pid in subprocess.run(['pgrep', '-f', '^%s .*%s' % (DAEMON, tmp_path)], capture_output=True, text=True).stdout.split():
            try:
                lines = dict(x.split(':', 1) for x in open('/proc/%s/status' % pid).read().splitlines() if ':' in x)
                found[int(pid)] = (int(lines['Uid'].split()[0]), int(lines['CapEff'], 16), os.readlink('/proc/%s/root' % pid))
            except OSError:
                pass
        return found

    def packet(payload, seq):
        head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40 + len(payload), 1, 0, 64, 6, 0, socket.inet_aton('198.18.0.5'), socket.inet_aton('203.0.113.9'))
        return b'\2\0\0\0\0\1\2\0\0\0\0\2\x08\0' + head + struct.pack('!HHIIBBHHH', 40000, 6881, seq, 1, 0x50, 0x18 if payload else 2, 8192, 0, 0) + payload
    os.makedirs('/var/empty', exist_ok=True)
    (tmp_path / 'dpid.conf').write_text('license lgpl\nstats %s\nevents %s\ninterface lo\ninterface bfdpi0\nrule bergfried_dpi_0123456789abcdef any bittorrent\n'
                                        % (tmp_path / 'stats.json', tmp_path / 'events.jsonl'))
    device = tap()
    # daemon(8) starts it again
    daemon = subprocess.Popen(['sh', '-c', 'trap "exit 0" TERM; while :; do "$0" -d -c "$1"; sleep 0.3; done', DAEMON, str(tmp_path / 'dpid.conf')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        opened = lambda x: [y['open'] for y in x['interfaces']]  # noqa: E731
        stats = wait(lambda x: x['probe'] and opened(x) == [True, True])
        # the probe is not in the numbers
        assert stats['blocked'] == 0 and '192.0.2.1' not in str(stats['clients'])
        # what reads the packets has no rights and sees an empty directory, the helper has both
        assert sorted(x[0] for x in processes().values()) == [0, 28021], processes()
        assert [x[1:] for x in processes().values() if x[0]] == [(0, '/var/empty')]
        # and it still reports what it finds
        os.write(device, packet(b'', 1))
        os.write(device, packet(b'\x13BitTorrent protocol' + bytes(8) + b'a' * 40, 2))
        for _ in range(50):
            if (tmp_path / 'events.jsonl').exists():
                break
            time.sleep(0.1)
        event = json.loads((tmp_path / 'events.jsonl').read_text())
        assert (event['protocol'].lower(), event['src'], event['dst'], event['action']) == ('bittorrent', '198.18.0.5', '203.0.113.9', 'block')
        os.close(device)
        wait(lambda x: opened(x) == [True, False])
        before = set(processes())
        device = tap()
        wait(lambda x: opened(x) == [True, True])
        assert len(processes()) == 2 and not before & set(processes())
        # without the inspection the helper ends, without the helper the inspection
        for user in (28021, 0):
            before = set(processes())
            os.kill([k for k, v in processes().items() if v[0] == user][0], signal.SIGKILL)
            for _ in range(100):
                if len(processes()) == 2 and not before & set(processes()):
                    break
                time.sleep(0.1)
            assert len(processes()) == 2 and not before & set(processes()), (user, processes())
        daemon.send_signal(signal.SIGTERM)
        for pid in [k for k, v in processes().items() if v[0]]:
            os.kill(pid, signal.SIGKILL)
        daemon.wait(10)
    finally:
        daemon.kill()
        for pid in processes():
            os.kill(pid, signal.SIGKILL)
        os.close(device)
