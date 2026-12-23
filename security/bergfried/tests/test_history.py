"""
Versions of the settings: written by whoever changed something, put back by the original classes of OPNsense
"""
import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest

from test_central import HERE, config, policy, tree  # noqa: F401
from lib.history import History, KEEP, lines


def save(path, text, user='root', what='/ui/bergfried made changes', time='1800000000.5'):
    path.write_text(text.replace('</opnsense>', '<revision><username>%s</username><time>%s</time><description>%s</description></revision></opnsense>' % (user, time, what)))


@pytest.fixture
def world(tmp_path):
    return tmp_path / 'config.xml', History(str(tmp_path / 'state'), str(tmp_path / 'config.xml'))


def test_versions(world, tmp_path):
    path, history = world
    save(path, config(policy(1, 'Employees')))
    assert history.update() == 'v1' and history.update() is None
    # something else was changed, or only the blanks
    save(path, config(policy(1, 'Employees'), interfaces=('wan', 'lan', 'opt1')).replace('<users/>', '<users/>\n   '))
    assert history.update() is None
    save(path, config(policy(1, 'Employees', action='allow'), extra='<BergfriedWaf><client_secret>geheim</client_secret></BergfriedWaf>'), user='erika', what='page x')
    assert history.update() == 'v2'
    assert [(x['id'], x['user'], x['what'], x['changed'] > 0) for x in history.list()['versions']] == [('v2', 'erika', 'page x', True), ('v1', 'root', '/ui/bergfried made changes', False)]
    assert oct((tmp_path / 'state/history/v2.json').stat().st_mode)[-3:] == '600'
    changes = history.diff('before', 'v2')['diff']
    assert '-Bergfried / security / "Employees" / entries = app:tiktok=block' in changes and '+Bergfried / security / "Employees" / entries = app:tiktok=allow' in changes
    # that a secret was changed is seen, the secret is not
    assert 'geheim' not in str(changes) and any('client_secret = (secret, ' in x for x in changes)
    assert history.diff('v2')['diff'] == [] and history.diff('v1')['diff'] == changes
    for bad in ('../../../etc/passwd', 'v9', 'x'):
        with pytest.raises(ValueError):
            history.diff(bad)


def test_not_forever(world):
    path, history = world
    for i in range(KEEP + 5):
        save(path, config(policy(1, 'P%d' % i)))
        os.utime(path, ns=(i, i))
        assert history.update()
    assert len(history.names()) == KEEP and history.names()[0] == 'v%d' % (KEEP + 5)


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE'), reason='PHP or OPNSENSE_CORE missing')
def test_back(world, tree, tmp_path):  # noqa: F811
    path, history = world
    save(path, config(policy(1, 'Employees') + policy(2, 'Servers', interfaces='opt1'), interfaces=('wan', 'lan', 'opt1')))
    history.update()

    def restore(name):
        out = subprocess.run(['php', os.path.join(HERE, 'remote_harness.php'), str(tree), str(tmp_path), 'restore', str(tmp_path / 'state/history' / (name + '.json'))], capture_output=True, text=True)
        assert out.stdout.startswith('['), out.stdout + out.stderr
        return json.loads(out.stdout)

    def names():
        return [x.findtext('name') for x in ET.parse(path).getroot().findall('./OPNsense/Bergfried/security/policy')]
    # another plugin was set up since, and the name of the firewall was changed
    save(path, config(policy(3, 'New'), interfaces=('wan', 'lan', 'opt1'), extra='<BergfriedMisp><url>https://misp.example.com</url></BergfriedMisp>').replace('<hostname>fw<', '<hostname>new<'))
    history.update()
    assert restore('v1') == [] and names() == ['Employees', 'Servers']
    root = ET.parse(path).getroot()
    assert root.findtext('./system/hostname') == 'new' and root.findtext('./OPNsense/BergfriedMisp/url') == 'https://misp.example.com'
    assert root.findtext('./revision/username') == 'admin' and 'v1' in root.findtext('./revision/description')
    # that is a version, too, and the way back is open
    assert history.update() == 'v3' and restore('v2') == [] and names() == ['New']
    # the interface of a policy is gone: nothing is changed, and it says why
    text = path.read_text()
    path.write_text(text.replace('<opt1>', '<opt9>').replace('</opt1>', '</opt9>'))
    problems = restore('v1')
    assert len(problems) == 1 and 'Servers' in problems[0] and names() == ['New']


def test_lines_of_everything():
    assert lines({'BergfriedX': '<BergfriedX version="1"><a>1</a><b/><api_key>x</api_key></BergfriedX>'})[0] == 'BergfriedX / a = 1'
