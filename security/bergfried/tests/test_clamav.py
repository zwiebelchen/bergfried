""" new signatures are in use for certain, also when ClamAV ignores a request """
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'scripts', 'bergfried'))
from lib import clamav  # noqa: E402


class Daemon:
    """ reads the folder only when it is not busy """
    def __init__(self, folder):
        self.folder, self.busy, self.known, self.reloads = folder, False, {}, 0

    def ask(self, data):
        if data == b'zRELOAD\0':
            self.reloads += 1
            if not self.busy:
                self.known = dict(x.split(':')[::2] for x in (self.folder / 'bergfried-loaded.hsb').read_text().splitlines())
            return 'RELOADING'
        size = int.from_bytes(data[10:14], 'big')
        text = data[14:14 + size]
        assert data.startswith(b'zINSTREAM\0') and data[14 + size:] == b'\0\0\0\0'
        name = self.known.get(hashlib.sha256(text).hexdigest())
        return 'stream: %s.UNOFFICIAL FOUND' % name if name else 'stream: OK'


def test_repeated_until_loaded(tmp_path):
    daemon, pending = Daemon(tmp_path), str(tmp_path / 'state' / 'pending')
    assert clamav.confirm(pending, daemon.ask) and daemon.reloads == 0
    clamav.reload(str(tmp_path), pending, daemon.ask)
    assert clamav.confirm(pending, daemon.ask) and daemon.reloads == 1 and not os.path.exists(pending)
    # ClamAV is still busy with the first change
    daemon.busy = True
    clamav.reload(str(tmp_path), pending, daemon.ask)
    assert not clamav.confirm(pending, daemon.ask)
    daemon.busy = False
    assert not clamav.confirm(pending, daemon.ask)      # asked again
    assert clamav.confirm(pending, daemon.ask) and daemon.reloads == 4


def test_without_clamav(tmp_path):
    pending = str(tmp_path / 'pending')
    clamav.reload(str(tmp_path), pending, lambda _: '')
    assert not clamav.confirm(pending, lambda _: '') and os.path.exists(pending)
    assert not clamav.answers(lambda _: '')
