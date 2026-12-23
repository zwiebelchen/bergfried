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
LANGUAGES = ['de']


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
        assert not re.search(r'[<>`\n]|\{\{', other), english
        assert '\\' in english or '\\' not in other, english
        assert '"' in english or '"' not in other, english
        for special in re.findall(r'https?://|\d+(?:[.,]\d+)? ?GB|os-[a-z-]+|(?:user|group):\w+', english):
            assert special in other or special.replace('.', ',') in other or 'user:name@' in other, (english, special)


@pytest.mark.parametrize('language', LANGUAGES)
def test_complete(language):
    have = set()
    for filename in CATALOGS:
        if '/%s/' % language in filename:
            have |= set(json.load(open(filename)))
    assert not sources() - have, 'texts without a translation'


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


@pytest.mark.skipif(not shutil.which('node'), reason='Node.js missing')
@pytest.mark.parametrize('language', [''] + LANGUAGES)
def test_scripts(tmp_path, language):
    """ no text ends a string of a script """
    known = {}
    for filename in CATALOGS:
        if language and '/%s/' % language in filename:
            known.update(json.load(open(filename)))
    for filename in glob.glob(VIEWS % ('*', '*')):
        page = re.sub(r"\{\{ lang\._\('((?:[^'\\\\]|\\\\.)*)'\) \}\}", lambda x: known.get(x.group(1).replace("\\'", "'"), x.group(1)), open(filename).read())
        page = re.sub(r'\{\{.*?\}\}', 'x', re.sub(r'\{#.*?#\}|\{%.*?%\}', '', page, flags=re.S), flags=re.S)
        for i, script in enumerate(re.findall(r'<script>(.*?)</script>', page, re.S)):
            target = tmp_path / ('%s-%d.js' % (os.path.basename(filename), i))
            target.write_text(script)
            result = subprocess.run(['node', '--check', str(target)], capture_output=True, text=True)
            assert result.returncode == 0, result.stderr[:600]
