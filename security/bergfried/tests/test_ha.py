""" high availability: what is synchronised is also applied on the backup node, switching off included """
import glob
import json
import os
import re
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, '..', '..')


def read(pattern):
    result = {}
    for name in glob.glob(os.path.join(ROOT, pattern), recursive=True):
        if os.path.isfile(name):
            with open(name, errors='replace') as handle:
                result[os.path.relpath(name, ROOT)] = handle.read()
    return result


INCLUDES = read('*/src/etc/inc/plugins.inc.d/*.inc')


def test_everything_is_synchronised():
    mounts = {m.replace('/', '.') for x in read('*/src/opnsense/mvc/app/models/OPNsense/*/*.xml').values()
              for m in re.findall(r'<mount>//(\S+)</mount>', x)}
    sections = {m for x in INCLUDES.values() for m in re.findall(r"'section' => '(\S+)'", x)}
    assert mounts == sections


def test_every_section_has_a_service():
    names = {m for x in INCLUDES.values() for m in re.findall(r"^\s+'name' => '(\S+)'", x, re.M)}
    for name, text in INCLUDES.items():
        for part in re.findall(r"'section' => .*?\]", text, re.S):
            wanted = re.search(r"'services' => \[(.*)", part, re.S)
            assert wanted and set(re.findall(r"'(\w+)'", wanted.group(1))) <= names, name


def test_every_template_is_rendered():
    """ by a command of a service or something it calls, the page itself is not opened there """
    folders = {x.split('/templates/')[1].rsplit('/', 1)[0] for x in read('*/src/opnsense/service/templates/**/+TARGETS')}
    texts = list(INCLUDES.values()) + list(read('*/src/opnsense/service/conf/actions.d/*.conf').values()) + \
        list(read('*/src/opnsense/scripts/bergfried/*.p*').values())
    commands = re.sub(r"['\", ]+", ' ', ' '.join(texts))
    assert len(folders) > 5
    for folder in folders:
        assert 'template reload %s' % folder in commands, folder


@pytest.mark.skipif(not shutil.which('php') or not os.access('/var/db/bergfried', os.W_OK), reason='PHP or /var/db/bergfried missing')
@pytest.mark.parametrize('plugin,prefix,section,state,active', [
    ('bergfried', 'bergfried', '<Bergfried><general><enabled>%d</enabled></general></Bergfried>', 'status.json', '{"enabled": true}'),
    ('bergfried-tls', 'bergfried_tls', '<BergfriedTls><enabled>%d</enabled></BergfriedTls>', 'tls_rules.json',
     '{"active": true, "interfaces": ["lan"]}'),
])
def test_switched_off_on_the_other_node(plugin, prefix, section, state, active):
    file = os.path.join('/var/db/bergfried', state)
    if os.path.exists(file):
        pytest.skip('in use')

    def services(enabled):
        result = subprocess.run(['php', os.path.join(HERE, 'ha_harness.php'), os.path.join(ROOT, plugin, 'src/etc/inc/plugins.inc.d', prefix + '.inc'),
                                 prefix, '<opnsense><OPNsense>%s</OPNsense></opnsense>' % (section % enabled)], capture_output=True, text=True)
        return json.loads(result.stdout or 'null'), result.stderr
    assert services(0)[0] == [] and prefix in services(1)[0]
    try:
        with open(file, 'w') as handle:
            handle.write(active)
        assert prefix in services(0)[0], services(0)
    finally:
        os.remove(file)
