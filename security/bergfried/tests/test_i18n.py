"""
Texts in other languages: English is in the source, the rest in data/bergfried/i18n/<language>/<plugin>.json
"""
import glob
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SECURITY = os.path.join(HERE, '..', '..')
VIEWS = os.path.join(SECURITY, '%s', 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'Bergfried', '%s.volt')
CATALOGS = sorted(glob.glob(os.path.join(SECURITY, '*', 'src', 'opnsense', 'data', 'bergfried', 'i18n', '??', '*.json')))
# pages that are complete
COMPLETE = {'de': [('bergfried', 'assistant'), ('bergfried', 'overview'), ('bergfried', 'index'), ('bergfried', 'report'), ('bergfried', 'events'), ('bergfried', 'central')]}


def texts(filename):
    return {x.replace("\\'", "'") for x in re.findall(r"lang\._\('((?:[^'\\]|\\.)*)'\)", open(filename).read())}


def sources():
    result = set()
    for filename in glob.glob(VIEWS % ('*', '*')):
        result |= texts(filename)
    for filename in glob.glob(os.path.join(SECURITY, '*', 'src', 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'Bergfried', 'forms', '*.xml')):
        result |= {x.text for x in ET.parse(filename).iter() if x.tag in ('label', 'help', 'hint') and x.text}
    return result


@pytest.mark.parametrize('filename', CATALOGS, ids=lambda x: '/'.join(x.split('/')[-2:]))
def test_catalog(filename):
    known = sources()
    for english, other in json.load(open(filename)).items():
        assert english in known, 'no longer used: ' + english
        assert other.strip() == other and other, english
        # the texts are put into scripts and attributes as they are
        assert not re.search(r'[\\<>`\n]|\{\{', other), english
        assert '"' in english or '"' not in other, english
        for special in re.findall(r'https?://|\d+(?:[.,]\d+)? ?GB|os-[a-z-]+|(?:user|group):\w+', english):
            assert special in other or special.replace('.', ',') in other or 'user:name@' in other, (english, special)


@pytest.mark.parametrize('language', COMPLETE)
def test_complete(language):
    have = set()
    for filename in CATALOGS:
        if '/%s/' % language in filename:
            have |= set(json.load(open(filename)))
    missing = set().union(*(texts(VIEWS % x) for x in COMPLETE[language])) - have
    assert not missing


@pytest.mark.skipif(not shutil.which('php'), reason='PHP missing')
def test_translator():
    code = '''class Fake { public $locale = "x"; public function _($t, $p = []) { return "OPNsense:" . $t; } public function getLocale() { return "de_DE.UTF-8"; } }
    require $argv[1]; $out = [];
    foreach (["de_DE", "en_US", "../x", "fr_FR"] as $l) { $t = new OPNsense\\\\Bergfried\\\\Translator(new Fake(), $l, $argv[2]);
        $out[$l] = [$t->_("Known attackers"), $t->_("Reboot"), $t->form([["id" => "Name", "label" => "Name", "help" => "Known attackers", "children" => [["label" => "Reboot"]]]]), $t->getLocale()]; }
    echo json_encode($out);'''.replace('\\\\', '\\')
    core = os.path.join(SECURITY, 'bergfried', 'src', 'opnsense')
    result = subprocess.run(['php', '-r', code, os.path.join(core, 'mvc', 'app', 'library', 'OPNsense', 'Bergfried', 'Translator.php'), os.path.join(core, 'data', 'bergfried', 'i18n')],
                            capture_output=True, text=True, check=True)
    answer = json.loads(result.stdout)
    assert answer['de_DE'] == ['Bekannte Angreifer', 'OPNsense:Reboot', [{'id': 'Name', 'label': 'Name', 'help': 'Bekannte Angreifer', 'children': [{'label': 'Reboot'}]}], 'de_DE.UTF-8']
    for language in ('en_US', '../x', 'fr_FR'):
        assert answer[language][0] == 'OPNsense:Known attackers'
