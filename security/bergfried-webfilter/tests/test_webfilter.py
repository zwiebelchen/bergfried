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
