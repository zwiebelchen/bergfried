"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    High availability: what one firewall has learned the other one knows, too
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'scripts', 'bergfried'))
from lib import peer  # noqa: E402
from lib.quarantine import Quarantine  # noqa: E402

PC, PC2 = '192.168.1.10', '192.168.1.11'


class Node:
    def __init__(self, folder):
        folder.mkdir()
        self.dir = str(folder)

    def quarantine(self):
        return Quarantine(self.dir, {'enabled': True, 'minutes': 60, 'triggers': ['av']}, ['192.168.1.0/24'], ['192.168.1.1'], None)

    def minute(self, *addresses):
        item = self.quarantine()
        item.learn(peer.inbox(self.dir))
        return [x['src'] for x in item.process([{'layer': 'av', 'action': 'block', 'src': x, 'detail': 'virus'} for x in addresses])]

    def isolated(self):
        with open(os.path.join(self.dir, 'quarantine.txt')) as handle:
            return handle.read().split()


def talk(a, b):
    """ as peer.php and bergfried.inc do it """
    data = json.loads(json.dumps(peer.own(a.dir)))
    answer = json.loads(json.dumps(peer.own(b.dir)))
    assert peer.accept(b.dir, data) and peer.accept(a.dir, answer)


def test_quarantine(tmp_path):
    a, b = Node(tmp_path / 'a'), Node(tmp_path / 'b')
    assert a.minute(PC) == [PC] and b.minute() == []
    talk(a, b)
    # no second event for the same thing
    assert b.minute() == [] and b.isolated() == [PC]
    talk(a, b)
    a.minute()
    # after the failover the other one goes on, and tells the first one when it is back
    assert b.minute(PC2) == [PC2]
    talk(a, b)
    a.minute()
    assert a.isolated() == b.isolated() == [PC, PC2]
    # released on one: released on both, however often they talk
    time.sleep(0.01)
    assert b.quarantine().release(PC)
    for _ in range(3):
        talk(a, b)
        a.minute(), b.minute()
    assert a.isolated() == b.isolated() == [PC2]
    # infected again
    time.sleep(0.01)
    a.minute(PC)
    talk(a, b)
    b.minute()
    assert b.isolated() == [PC, PC2]


def test_rubbish(tmp_path):
    a = Node(tmp_path / 'a')
    a.minute()
    now = time.time()
    good = {'since': now, 'until': now + 600}
    peer.accept(a.dir, {'version': 1, 'quarantine': {'192.168.1.1': good, '8.8.8.8': good, 'x; rm': good, PC: 5, PC2: {'since': 'x', 'until': None}}, 'released': {PC: 'x'}, 'sessions': 'x' and []})
    a.minute()
    assert a.isolated() == [] and not peer.accept(a.dir, {'version': 2}) and not peer.accept(a.dir, 'Authentication failed')
    assert not peer.NAME.match('../bergfried_state_x') and peer.NAME.match('bergfried_state_Ab12')


def test_users(tmp_path):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'bergfried-identity', 'src', 'opnsense', 'scripts', 'bergfried', 'lib'))
    import identity_store
    a, b = Node(tmp_path / 'a'), Node(tmp_path / 'b')
    now = time.time()
    stores = [identity_store.IdentityStore(os.path.join(x.dir, 'identity')) for x in (a, b)]
    for store in stores:
        os.makedirs(store.spool)
        store.process()
    with open(os.path.join(stores[0].spool, 'x.json'), 'w') as handle:
        json.dump({'dc': 'dc03', 'events': [{'user': 'lisa', 'ip': PC, 'time': now - 5000, 'domain': 'INTERN'}]}, handle)
    stores[0].process()
    stores[0].sync_local([{'user': 'vpn', 'address': '10.9.0.2', 'source': 'openvpn'}])
    talk(a, b)
    stores[1].process()
    assert {k: v['user'] for k, v in stores[1].sessions().items()} == {PC: 'lisa'} and list(stores[1].agents()) == []
    # logged off by hand: does not come back
    stores[0].remove(PC)
    talk(a, b)
    stores[0].process()
    assert PC not in stores[0].sessions()


def test_wanted(tmp_path):
    config = tmp_path / 'config.xml'
    config.write_text('<opnsense><hasync><synchronizetoip>10.0.0.2</synchronizetoip></hasync></opnsense>')
    assert peer.wanted(str(config))
    config.write_text('<opnsense><hasync><synchronizetoip/></hasync></opnsense>')
    assert not peer.wanted(str(config)) and not peer.wanted(str(tmp_path / 'none'))
    assert not peer.talk(str(tmp_path), '/bin/false')
