"""
Known files: lists, own checksums and what ClamAV makes of them
"""
import hashlib
import io
import json
import os
import re
import subprocess
import zipfile

import pytest

from test_yara import CLAMSCAN, SRC, need_clamav, traverse  # noqa: F401
import hashes

A, B, C, D = (hashlib.sha256(x).hexdigest() for x in (b'a', b'b', b'c', b'd'))
CONFIG = '''<opnsense><OPNsense><BergfriedYara><hashes>1</hashes><hash_sources>%s</hash_sources><bazaar_secret>%s</bazaar_secret>
<hash_block>%s</hash_block><hash_allow>%s</hash_allow></BergfriedYara></OPNsense></opnsense>'''


def eset():
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as z:
        z.writestr('malware-ioc-master/Some Group/samples.sha256', '%s\n%s\n' % (A.upper(), sorted(hashes.EMPTY)[-1]))
        z.writestr('malware-ioc-master/Some Group/samples.sha1', '0' * 40)
        z.writestr('malware-ioc-master/README', B)
    return out.getvalue()


LISTS = {'eset': eset(), 'sigbase': ('# MD5;COMMENT\n# %s;example\n%s;Dark Tool https://report.example/x\n%s; md5\nnonsense\n' % (C, B, 'ab' * 16)).encode(),
         'bazaar': ('# "first_seen_utc","sha256_hash"\n"2026-12-23 10:00:00", "%s", "%s", "%s", "abuse_ch", "a, b.exe", "exe", "application/x-dosexec", "AgentTesla", "n/a"\n' % (C, 'cd' * 16, 'ef' * 20)).encode()}


@pytest.fixture
def env(tmp_path, monkeypatch):
    fetched = []

    def fetch(url):
        fetched.append(url)
        for key, value in LISTS.items():
            if re.fullmatch(re.escape(hashes.SOURCES[key]['url']).replace('%s', '.*'), url):
                if isinstance(value, Exception):
                    raise value
                return value
        raise ValueError(url)
    (tmp_path / 'clamav').mkdir()
    monkeypatch.setattr(hashes, 'fetch', fetch)
    monkeypatch.setattr(hashes, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(hashes, 'CLAMAV_DIR', str(tmp_path / 'clamav'))

    def settings(sources='eset,sigbase', key='', block='', allow=''):
        (tmp_path / 'config.xml').write_text(CONFIG % (sources, key, block, allow))
        return hashes.load_settings(str(tmp_path / 'config.xml'))
    return settings, fetched, tmp_path / 'clamav'


def content(folder):
    return {x.name.split('.')[1]: x.read_text().splitlines() for x in folder.iterdir()}


def test_lists(env):
    settings, fetched, folder = env
    assert hashes.apply(settings(), now=1e9)
    found = content(folder)
    assert set(found) == {'hsb', 'hdb'}
    assert sorted(found['hsb']) == sorted(['%s:*:Known.Eset.Some_Group:73' % A, '%s:*:Known.Sigbase.Dark_Tool:73' % B])
    assert found['hdb'] == ['%s:*:Known.Sigbase.md5:73' % ('ab' * 16)]
    # once a day is enough
    assert not hashes.apply(settings(), now=1e9 + 3600) and len(fetched) == 2
    hashes.apply(settings(), now=1e9 + 86400)
    assert len(fetched) == 4
    result = hashes.status(settings())
    assert [(x['name'].split(' ')[0], x['count'], x['error']) for x in result['sources']] == [('ESET', 1, ''), ('signature-base', 2, '')] and result['count'] == 3
    # switched off
    off = dict(settings(), enabled=False)
    assert hashes.apply(off, now=2e9) and content(folder) == {} and hashes.status(off)['enabled'] is False


def test_own(env):
    settings, _, folder = env
    chosen = settings('eset', block='%s  bad.exe from mail\n# note\nnot a hash\n%s' % (D.upper(), 'ab' * 16), allow='good tool %s' % A)
    hashes.apply(chosen, now=1e9)
    found = content(folder)
    assert found == {'hsb': ['%s:*:Known.Own.bad_exe_from_mail:73' % D], 'hdb': ['%s:*:Known.Own.Malware:73' % ('ab' * 16)], 'sfp': ['%s:*:Own.Good:73' % A]}
    assert hashes.status(chosen)['notes'] == ['no checksum in this line: not a hash']


def test_bazaar(env, monkeypatch):
    settings, fetched, folder = env
    hashes.apply(settings('bazaar'), now=1e9)
    assert not fetched and 'Auth-Key' in hashes.status(settings('bazaar'))['sources'][0]['error']
    # the key was entered: at once
    chosen = settings('bazaar', key='secret-key-of-somebody')
    hashes.apply(chosen, now=1e9 + 5)
    assert fetched == ['https://mb-api.abuse.ch/v2/files/exports/secret-key-of-somebody/recent.csv'] and content(folder) == {'hsb': ['%s:*:Known.Bazaar.AgentTesla:73' % C]}
    # the list forgets after two days, Bergfried after 90
    monkeypatch.setitem(LISTS, 'bazaar', LISTS['bazaar'].replace(C.encode(), D.encode()))
    hashes.apply(chosen, now=1e9 + 50 * 86400)
    assert len(content(folder)['hsb']) == 2
    hashes.apply(chosen, now=1e9 + 95 * 86400)
    assert len(content(folder)['hsb']) == 1
    # an error keeps what is there and does not tell the key
    monkeypatch.setitem(LISTS, 'bazaar', ValueError('403 for https://mb-api.abuse.ch/v2/files/exports/secret-key-of-somebody/recent.csv'))
    hashes.apply(chosen, now=1e9 + 96 * 86400)
    error = hashes.status(chosen)['sources'][0]['error']
    assert '***' in error and 'secret' not in error and len(content(folder)['hsb']) == 1


def test_key_stays_in_the_configuration():
    import jinja2
    environment = jinja2.Environment(extensions=['jinja2.ext.do'])
    text = open(os.path.join(SRC, 'service', 'templates', 'OPNsense', 'BergfriedYara', 'yara.json')).read()
    result = json.loads(environment.from_string(text).render(OPNsense={'BergfriedYara': {'enabled': '1', 'rules': 'x', 'bazaar_secret': 'geheim', 'hash_block': 'y'}}))
    assert result == {'yara': {'enabled': '1', 'rules': 'x'}, 'clamav': '0'}


@need_clamav
def test_clamav(env, tmp_path):
    """ the real scanner: whole files, files in archives, and an exception that wins """
    settings, _, folder = env
    bad, good = b'known malware ' * 50, b'harmless ' * 50
    hashes.apply(settings('eset', block='%s Bad\n%s Md5' % (hashlib.sha256(bad).hexdigest(), hashlib.md5(good).hexdigest())), now=1e9)
    files = tmp_path / 'files'
    files.mkdir()
    (files / 'bad').write_bytes(bad)
    (files / 'good').write_bytes(good)
    (files / 'other').write_bytes(bad + b'.')
    with zipfile.ZipFile(files / 'bad.zip', 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('x.exe', bad)

    def scan():
        result = subprocess.run([CLAMSCAN, '--no-summary', '-d', str(folder), '-r', str(files)], capture_output=True, text=True)
        assert 'Error' not in result.stderr and 'Malformed' not in result.stderr, result.stderr
        return {os.path.basename(x.split(':')[0]): x.split(': ')[1] for x in result.stdout.splitlines() if x.endswith('FOUND')}
    found = scan()
    assert set(found) == {'bad', 'bad.zip', 'good'} and found['bad'].startswith('Known.Own.Bad')
    hashes.apply(settings('eset', block='%s Bad\n%s Md5' % (hashlib.sha256(bad).hexdigest(), hashlib.md5(good).hexdigest()), allow=hashlib.sha256(good).hexdigest()), now=1e9)
    assert set(scan()) == {'bad', 'bad.zip'}
