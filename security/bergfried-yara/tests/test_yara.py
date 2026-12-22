"""
Tests for os-bergfried-yara. With clamscan the rules are tried for real.
YARA_FORGE: path of the real collection (yara-rules-core.yar).
"""
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

import jinja2
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'src', 'opnsense')
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'tests'))
sys.path.insert(0, os.path.join(SRC, 'scripts', 'bergfried'))

from test_compiler import traverse  # noqa: E402
import yara  # noqa: E402

CLAMSCAN = shutil.which('clamscan')
need_clamav = pytest.mark.skipif(CLAMSCAN is None, reason='clamscan not installed')
OWN = r'''
import "pe"
/* rule commented { strings: $a = "x" condition: $a } */
rule Own_Good : tag
{
    meta:
        text = "a } brace and rule fake { in a string"
    strings:
        $a = "bergfried-own-pattern" // }
        $b = /berg[a-z]{3,8}\/x/
        $c = { 62 65 72 67 [2-4] 69 65 64 }
    condition:
        any of them
}
rule Own_Module { strings: $a = "module-pattern" condition: $a and pe.number_of_sections > 1 }
rule Own_Broken { strings: $a = "broken-pattern" condition: $a and nonsense }
rule Own_After { strings: $a = "after-the-broken-one" condition: $a }
private rule Own_Private { strings: $a = "private-pattern" condition: $a }
rule Own_Refers { strings: $a = "refers-pattern" condition: $a and Own_Good }
rule Own_Off { strings: $a = "off-pattern" condition: $a }
'''
FORGE = '''/*
 * YARA-Forge YARA Rule Package
 */

/*
 * YARA Rule Set
 * Repository Name: Free
 * LICENSE
 *
 * # Detection Rule License (DRL) 1.1
 */
rule Free_One : FILE { strings: $a = "forge-pattern-one" condition: $a }
rule Free_Alarm { strings: $a = "part-of-a-good-program" condition: $a }
/*
 * YARA Rule Set
 * Repository Name: Closed
 * LICENSE
 *
 * NO LICENSE SET
 */
rule Closed_One { strings: $a = "closed-pattern" condition: $a }
'''


def render(xml):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(SRC, 'service', 'templates')),
                             trim_blocks=True, extensions=['jinja2.ext.do', 'jinja2.ext.loopcontrols'])
    return env.get_template('OPNsense/BergfriedYara/yara.json').render(traverse(ET.fromstring(xml)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    for name in ('clamav', 'good', 'state'):
        (tmp_path / name).mkdir()
    (tmp_path / 'good' / 'program').write_text('this is part-of-a-good-program, harmless')
    monkeypatch.setattr(yara, 'CLAMAV_DIR', str(tmp_path / 'clamav'))
    monkeypatch.setattr(yara, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(yara, 'CLAMSCAN', CLAMSCAN or '/nonexistent')
    monkeypatch.setattr(yara, 'GOODWARE', [str(tmp_path / 'good')])
    monkeypatch.setattr(yara, 'fetch', lambda: FORGE)

    def settings(enabled='1', public='1'):
        rules = ET.Element('rules')
        rules.text = OWN
        xml = '<opnsense><OPNsense><clamav><general><enabled>1</enabled></general></clamav><BergfriedYara><enabled>%s</enabled>' \
              '<public>%s</public><off>Own_Off</off>%s</BergfriedYara></OPNsense></opnsense>' % (
                  enabled, public, ET.tostring(rules, encoding='unicode'))
        (tmp_path / 'yara.json').write_text(render(xml))
        return yara.load_settings(str(tmp_path / 'yara.json'))

    def scan(text):
        (tmp_path / 'sample').write_text(text)
        return subprocess.run([CLAMSCAN, '--no-summary', '-d', str(tmp_path / 'clamav'), str(tmp_path / 'sample')],
                              capture_output=True, text=True)
    return settings, scan, tmp_path


def test_split_rules():
    rules = yara.split_rules(OWN)
    assert [x[0] for x in rules] == ['Own_Good', 'Own_Module', 'Own_Broken', 'Own_After', 'Own_Private', 'Own_Refers', 'Own_Off']
    assert rules[0][1].endswith('any of them\n}') and rules[4][3]
    assert [x[0] for x in yara.supported(rules, ['Own_Off'])] == ['Own_Good', 'Own_Broken', 'Own_After']


def test_licenses():
    sources, dropped = yara.open_sources(FORGE)
    assert [(x[0], x[1], len(x[2])) for x in sources] == [('Free', 'DRL 1.1', 2)] and dropped == 1


@need_clamav
def test_install(env):
    settings, scan, tmp_path = env
    assert yara.apply(settings())
    for text, rule in (('bergfried-own-pattern', 'Own_Good'), ('after-the-broken-one', 'Own_After'),
                       ('forge-pattern-one', 'Free_One')):
        result = scan('xx %s xx' % text)
        assert 'YARA.%s.UNOFFICIAL FOUND' % rule in result.stdout, result.stdout + result.stderr
        assert 'LibClamAV' not in result.stderr
    for text in ('broken-pattern', 'module-pattern', 'closed-pattern', 'off-pattern', 'part-of-a-good-program'):
        assert scan(text).returncode == 0, text
    status = yara.status(settings())
    assert status['active'] and status['own'] == 2 and status['public']['rules'] == 1
    assert status['public']['unlicensed'] == 1 and status['public']['false_positives'] == ['Free_Alarm']
    assert sorted(x.split(':')[0] for x in status['notes']) == [
        'own rule Own_Broken', 'own rule Own_Module', 'own rule Own_Private', 'own rule Own_Refers']
    assert not yara.apply(settings())       # nothing new
    assert yara.apply(settings(enabled='0')) and list((tmp_path / 'clamav').iterdir()) == []


@need_clamav
def test_failed_download_keeps_rules(env, monkeypatch):
    settings, scan, tmp_path = env
    yara.apply(settings())
    state = json.loads((tmp_path / 'state' / 'state.json').read_text())
    state['last_success'] -= 25 * 3600
    (tmp_path / 'state' / 'state.json').write_text(json.dumps(state))

    def broken():
        raise OSError('no network')
    monkeypatch.setattr(yara, 'fetch', broken)
    yara.apply(settings())
    assert 'Free_One' in scan('forge-pattern-one').stdout
    assert any('no network' in x for x in yara.status(settings())['notes'])


def test_without_clamav(env, monkeypatch):
    settings, _, tmp_path = env
    monkeypatch.setattr(yara, 'CLAMSCAN', '/nonexistent')
    yara.apply(settings())
    assert 'not installed' in yara.status(settings())['problems'][0]


@need_clamav
@pytest.mark.skipif(not os.environ.get('YARA_FORGE'), reason='YARA_FORGE not set')
def test_real_collection(env, monkeypatch):
    settings, scan, tmp_path = env
    text = open(os.environ['YARA_FORGE']).read()
    monkeypatch.setattr(yara, 'fetch', lambda: text)
    monkeypatch.setattr(yara, 'GOODWARE', ['/usr/bin', '/usr/sbin'])
    yara.apply(settings())
    public = yara.status(settings())['public']
    print(public)
    assert public['rules'] > 1000 and public['unlicensed'] > 0
    result = scan('nothing')
    assert result.returncode == 0 and 'LibClamAV' not in result.stderr, result.stderr[:2000]
