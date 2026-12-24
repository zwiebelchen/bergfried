"""
Tests for the web filter providers (category, ads), downloads are faked.
Needs the Bergfried core from the same repository (security/bergfried).
"""
import io
import json
import os
import sys
import tarfile
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
WEBFILTER = os.path.join(HERE, '..', 'src', 'opnsense')
BERGFRIED = os.path.join(HERE, '..', '..', 'bergfried', 'src', 'opnsense')
sys.path.insert(0, os.path.join(BERGFRIED, 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'tests'))

import lib.providers  # noqa: E402
lib.providers.__path__.append(os.path.join(WEBFILTER, 'scripts', 'bergfried', 'lib', 'providers'))

from lib.providers import webfilter_lists  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from test_compiler import render  # noqa: E402

POLICY = """
<opnsense><interfaces><lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan></interfaces>
<OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <policies>
    <policy uuid="cccccccc-0000-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>lan</network>
      <selectors>ads:multi,category:gambling,category:nonexistent</selectors>
    </policy>
  </policies>
</Bergfried></OPNsense></opnsense>
"""


def ut1_archive(category, domains):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        data = ('\n'.join(domains) + '\n').encode()
        info = tarfile.TarInfo('%s/domains' % category)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture
def downloads(monkeypatch):
    calls = []

    def fake_fetch(url, last_modified=None):
        calls.append((url, last_modified))
        if 'hagezi' in url:
            return 200, b'# HaGeZi\nads.example.com\ntracker.example.net\n*.wild.example.org\nnot_a domain\n', 'LM1'
        if 'gambling' in url:
            return 200, ut1_archive('gambling', ['casino.example', 'bet.example.com']), 'LM2'
        raise OSError('unexpected url %s' % url)

    monkeypatch.setattr(webfilter_lists, 'fetch', fake_fetch)
    monkeypatch.setenv('BERGFRIED_CATALOG_ADS', os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'ads.json'))
    monkeypatch.setenv('BERGFRIED_CATALOG_CATEGORY',
                       os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'category.json'))
    return calls


def run(tmp_path, update=False):
    resolver = NetworkResolver({'lan': {'ipaddr': '192.168.40.1', 'subnet': '24'}})
    return compile_policy(render(tmp_path, POLICY), str(tmp_path / 'state'), update_providers=update,
                          dns_resolver=resolver)[0]


def test_catalogs():
    for name in ('ads', 'category'):
        data = json.load(open(os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', '%s.json' % name)))
        assert data['prefix'] == name and len(data['items']) > 5
    assert 'gambling' in json.load(open(os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'category.json')))['items']


def test_lists_into_dns(tmp_path, downloads):
    status = run(tmp_path)
    assert {'ads', 'category'} <= set(status['providers'])
    item = list(status['policies'].values())[0]
    assert item['layers'] == ['dns']
    assert item['entries'] == 5  # 3 ads + 2 gambling
    assert any('category:nonexistent: unknown selector' in w for w in item['warnings'])

    dns = json.loads((tmp_path / 'state' / 'dns_policies.json').read_text())
    files = dns['policies'][0]['domain_files']
    assert sorted(f['name'] for f in files) == ['ads:multi', 'category:gambling']
    ads = [f for f in files if f['name'] == 'ads:multi'][0]
    assert open(ads['path']).read().split() == ['ads.example.com', 'tracker.example.net', 'wild.example.org']
    assert ads['wildcard'] is True


def test_download_at_most_daily(tmp_path, downloads):
    run(tmp_path)
    assert len(downloads) == 2
    run(tmp_path, update=True)        # within 24 hours: nothing
    assert len(downloads) == 2
    store = webfilter_lists.ListStore(str(tmp_path / 'state'), 'ads')
    meta = store.meta('multi')
    meta['last_success'] -= 25 * 3600
    store._save_meta('multi', meta)
    run(tmp_path, update=True)        # 25 hours later, with If-Modified-Since
    assert downloads[-1] == ('https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/'
                             'multi-onlydomains.txt', 'LM1')


def test_failure_backoff(tmp_path, downloads, monkeypatch):
    def broken(url, last_modified=None):
        downloads.append((url, last_modified))
        raise OSError('network down')
    monkeypatch.setattr(webfilter_lists, 'fetch', broken)
    status = run(tmp_path)
    assert any('not downloaded yet (network down)' in w for w in list(status['policies'].values())[0]['warnings'])
    count = len(downloads)
    run(tmp_path)                     # retry only after an hour
    assert len(downloads) == count


ENFORCE = """
<opnsense><interfaces><lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan></interfaces>
<OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <enforce><enabled>1</enabled><interfaces>lan</interfaces><block_doh>doh</block_doh><canary>1</canary></enforce>
</Bergfried></OPNsense></opnsense>
"""


@pytest.fixture
def bypass_downloads(monkeypatch):
    calls = []

    def fake_fetch(url, last_modified=None):
        calls.append(url)
        if url.endswith('/doh-onlydomains.txt'):
            return 200, b'# HaGeZi DoH\ndns.google\ncloudflare-dns.com\n*.nextdns.io\n', 'LM'
        if url.endswith('doh-ipv4.txt'):
            return 200, b'1.1.1.1             # cloudflare\n8.8.8.8 # google\n10.0.0.1 # private, dropped\nbogus\n', 'LM'
        if url.endswith('doh-ipv6.txt'):
            return 200, b'2606:4700:4700::1111   # cloudflare\n', 'LM'
        raise OSError('unexpected url %s' % url)

    monkeypatch.setattr(webfilter_lists, 'fetch', fake_fetch)
    monkeypatch.setenv('BERGFRIED_CATALOG_BYPASS', os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'bypass.json'))
    monkeypatch.setenv('BERGFRIED_CATALOG_ADS', os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'ads.json'))
    monkeypatch.setenv('BERGFRIED_CATALOG_CATEGORY',
                       os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'category.json'))
    return calls


def test_enforce_blocks_doh(tmp_path, bypass_downloads):
    state = tmp_path / 'state'
    status = compile_policy(render(tmp_path, ENFORCE), str(state))[0]
    assert status['enforce']['active'] and status['enforce']['warnings'] == []
    assert status['enforce']['doh_ips'] == 3
    assert (state / 'enforce_doh.txt').read_text().split() == ['1.1.1.1/32', '8.8.8.8/32', '2606:4700:4700::1111/128']
    dns = json.loads((state / 'dns_policies.json').read_text())
    virtual = [x for x in dns['policies'] if x.get('uuid') == 'bergfried-enforce'][0]
    assert virtual['rcode'] == 'NXDOMAIN'
    assert [x['name'] for x in virtual['domain_files']] == ['bypass:doh']
    with open(virtual['domain_files'][0]['path']) as handle:
        assert handle.read().split() == ['cloudflare-dns.com', 'dns.google', 'nextdns.io']
    assert 'use-application-dns.net' in virtual['domains']
    # second run within 24 hours: no new downloads
    count = len(bypass_downloads)
    compile_policy(render(tmp_path, ENFORCE), str(state), update_providers=True)
    assert len(bypass_downloads) == count


def test_bypass_catalog():
    items = json.load(open(os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'bypass.json')))['items']
    assert set(items) == {'doh', 'vpn-proxy'}


def test_threat_lists(tmp_path, monkeypatch):
    calls = []

    def fake_fetch(url, last_modified=None):
        calls.append(url)
        if 'feodotracker' in url:
            return 200, b'# Feodo\n185.100.87.1\n185.100.87.2\n', None
        if 'drop_v4' in url:
            return 200, b'{"cidr":"45.9.148.0/24","sblid":"SBL1","rir":"ripencc"}\n{"type":"metadata","timestamp":1}\n', None
        if 'drop_v6' in url:
            return 200, b'{"cidr":"2a0e:fe40::/32","sblid":"SBL2","rir":"ripencc"}\n', None
        if 'urlhaus-filter-domains' in url:
            return 200, b'# Title: Online Malicious Domains Blocklist\nbad.example.com\n203.0.114.7\n192.168.1.1\n', None
        if 'compromised' in url:
            return 200, b'91.92.0.66\n10.1.1.1\n0.0.0.0/0\n128.0.0.0/1\n::/0\n', None
        if '-ag' in url:
            return 200, (b'! Title: x\n||github.com/Evil/a/raw/main/x.exe^$all\n||whole.example^$all\n||docs.google.com/a?b=1&amp;c=\xc3\xa4^$all\n'
                         b'||github.com/^$all\n||1.2.3.4:81/bin^$all\n||bad host/x^$all\n'), None
        if 'tif' in url:
            return 200, b'# TIF\nevil.example\n', None
        raise OSError(url)

    monkeypatch.setattr(webfilter_lists, 'fetch', fake_fetch)
    monkeypatch.setenv('BERGFRIED_CATALOG_THREAT', os.path.join(WEBFILTER, 'data', 'bergfried', 'catalog', 'threat.json'))
    from lib.providers.threat import Provider
    provider = Provider({'policies': []}, str(tmp_path))
    c2 = provider.resolve('c2')
    assert c2.networks == {'185.100.87.1/32', '185.100.87.2/32'} and not c2.domain_files
    drop = provider.resolve('drop')
    assert drop.networks == {'45.9.148.0/24', '2a0e:fe40::/32'}
    assert provider.resolve('compromised').networks == {'91.92.0.66/32'}     # private address dropped
    assert provider.resolve('malware-ip').networks == {'203.0.114.7/32'}
    malware = provider.resolve('malware')
    assert malware.domain_files[0]['sni'] and open(malware.domain_files[0]['path']).read() == 'evil.example\n'
    assert provider.resolve('unknown') is None
    # customers of website builders by name, from two lists
    assert [open(x['path']).read() for x in provider.resolve('hosted').domain_files] == ['whole.example\n', 'bad.example.com\n']
    # the path is only visible in decrypted traffic: without that nothing is downloaded
    before = len(calls)
    assert not provider.resolve('malware-links').link_files and len(calls) == before
    on = Provider({'policies': [], 'extensions': {'BergfriedTls': {'enabled': '1'}, 'BergfriedHtmlFilter': {'enabled': '1'}}}, str(tmp_path))
    [links] = on.resolve('malware-links').link_files
    assert links['name'] == 'URLhaus' and links['count'] == 3 and links['version']
    assert open(links['path']).read() == '1.2.3.4:81/bin\ndocs.google.com/a?b=1&c=%C3%A4\ngithub.com/Evil/a/raw/main/x.exe\n'
    assert len(on.resolve('phishing-links')) == 3
    # threats every 4 hours, everything else once a day
    now = time.time()
    assert not provider.store.due('c2', now + 3 * 3600) and provider.store.due('c2', now + 4 * 3600)
    assert not webfilter_lists.ListStore(str(tmp_path), 'threat').due('c2', now + 20 * 3600)


def test_broken_lists(tmp_path, monkeypatch):
    """ half of a list, an error page, the same again: the last good one stays, and nothing is loaded for nothing """
    answer = {}

    def fetch(url, last_modified=None):
        if isinstance(answer['data'], Exception):
            raise answer['data']
        return 200, answer['data'], None
    monkeypatch.setattr(webfilter_lists, 'fetch', fetch)
    store = webfilter_lists.ListStore(str(tmp_path), 'threat', 0)
    full = ''.join('host%d.example\n' % i for i in range(3000)).encode()
    answer['data'] = full
    assert store.refresh('x', 'u') is True
    version = store.domain_file('x')['version']
    answer['data'] = b'# another date\n' + full
    assert store.refresh('x', 'u') is False and store.domain_file('x')['version'] == version
    answer['data'] = full[:20000]
    assert store.refresh('x', 'u') is False and store.domain_file('x')['count'] == 3000 and 'entries are left' in store.meta('x')['error']
    # longer and longer pauses
    now, answer['data'] = time.time(), OSError('429')
    assert not store.due('x', now + 3000) and store.due('x', now + 3700)
    for _ in range(3):
        meta = store.meta('x')
        store._save_meta('x', dict(meta, last_attempt=0))
        store.refresh('x', 'u')
    assert not store.due('x', now + 7 * 3600) and store.due('x', now + 8.1 * 3600)
    # after three days it seems to be meant that way
    answer['data'] = full[:20000]
    store._save_meta('x', dict(store.meta('x'), last_attempt=0, last_success=now - 4 * 86400))
    assert store.refresh('x', 'u') is True and store.meta('x')['failures'] == 0


def test_unchanged_lists(monkeypatch):
    """ GitHub knows no time of the last change, only an ETag: 15 MB are not loaded again for nothing """
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.headers.get('If-None-Match') == '"abc"':
                self.send_response(304)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header('ETag', '"abc"')
            self.end_headers()
            self.wfile.write(b'evil.example')
    server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = 'http://127.0.0.1:%d/' % server.server_port
    assert webfilter_lists.fetch(url) == (200, b'evil.example', 'etag "abc"')
    assert webfilter_lists.fetch(url, 'etag "abc"') == (304, None, 'etag "abc"')
    server.shutdown()

