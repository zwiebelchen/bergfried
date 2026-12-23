"""
Selection lists of the pages: networks, devices, users and groups
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried')
sys.path.insert(0, SCRIPTS)

from lib import choices  # noqa: E402

CONFIG = '''<opnsense><interfaces><lan><descr>Office &lt;b&gt;</descr></lan></interfaces><system>
<user><name>lars</name></user><user><name>old</name><disabled>1</disabled></user><user><name>a,b</name></user>
<group><name>admins</name></group></system></opnsense>'''


class Resolver:
    def resolve(self, name):
        return {'lan': ['192.168.1.1/24', 'fe80::1/64'], 'wan': ['11.1.1.5/24'], 'openvpn': ['10.10.12.0/24']}.get(name)


def test_collect(tmp_path, monkeypatch):
    (tmp_path / 'config.xml').write_text(CONFIG)
    monkeypatch.setattr(choices, 'CONFIG', str(tmp_path / 'config.xml'))
    mac = '00:1b:a9:11:22:%02x'
    device = {'maker': 'Brother', 'last': 1, 'first': 1}
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': {
        mac % 1: dict(device, name='printer', type='printer', addresses=['192.168.1.20']), mac % 2: dict(device, name='tv', addresses=['192.168.1.21']),
        mac % 3: dict(device, name='TV', addresses=['192.168.1.22']), mac % 4: dict(device, name='', addresses=[])}}))
    (tmp_path / 'groups.json').write_text(json.dumps({'staff': {'name': 'Staff'}, 'admins': {'name': 'Admins'}}))
    (tmp_path / 'stats.json').write_text(json.dumps({'clients': {'10.10.12.2': {}, '192.168.1.20': {}}}))
    policy = {'interfaces': {'lan': {}, 'wan': {}, 'openvpn': {}, 'lo0': {}}, 'extensions': {'BergfriedIdentity': {'enabled': '1'}}}
    found = choices.collect(policy, Resolver(), str(tmp_path), {'10.10.12.2': {'user': 'Lars'}, 'x': 'broken'},
                            stats=str(tmp_path / 'stats.json'), identity=str(tmp_path))
    # the internet is not offered, neither are link-local networks
    assert found['networks'] == [{'value': '192.168.1.0/24', 'text': 'Office <b>', 'info': '192.168.1.0/24'},
                                 {'value': '10.10.12.0/24', 'text': 'OpenVPN', 'info': '10.10.12.0/24'}]
    assert {x['value']: x['info'] for x in found['kinds']}['device:*printer'] == '1'
    # one that is called like another one goes by its hardware address, a VPN client by its address
    assert sorted(x['value'] for x in found['devices']) == ['10.10.12.2', 'device:00-1b-a9-11-22-02', 'device:00-1b-a9-11-22-03', 'device:00-1b-a9-11-22-04', 'device:printer']
    assert next(x for x in found['devices'] if x['value'] == '10.10.12.2')['info'] == 'Lars'
    assert [x['value'].lower() for x in found['users']] == ['user:lars'] and found['users'][0]['info'] == '10.10.12.2'
    assert [x['value'].lower() for x in found['groups']] == ['group:admins', 'group:staff'] and found['identity']


def test_nothing_known(tmp_path, monkeypatch):
    monkeypatch.setattr(choices, 'CONFIG', str(tmp_path / 'missing'))
    assert choices.collect({}, Resolver(), str(tmp_path), None, stats=str(tmp_path / 'x'), identity=str(tmp_path)) == {
        'identity': False, 'networks': [], 'devices': [], 'users': [], 'groups': [], 'kinds': [dict(x, info='0') for x in choices.collect({}, Resolver(), str(tmp_path), None)['kinds']]}
