""" a power failure or a full disk: files that are empty, cut off or full of something else """
import errno
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src/opnsense/scripts/bergfried'))
from lib import files, space  # noqa: E402
from lib.events import EventStore  # noqa: E402
from lib.mend import Mend  # noqa: E402
from test_compiler import CONFIG, render  # noqa: E402

SCRIPT = os.path.join(os.path.dirname(__file__), '..', 'src/opnsense/scripts/bergfried/bergfried.py')
DAMAGE = {'empty': lambda x: b'', 'zeros': lambda x: b'\0' * max(len(x), 64), 'cut': lambda x: x[:len(x) // 2], 'junk': lambda x: b'\xff\xfe\x01SQL' * 40}
MORE = '''<quarantine><enabled>1</enabled><interfaces>lan</interfaces><on_av>1</on_av></quarantine><logging><retention>30</retention></logging>
<incidents><enabled>1</enabled></incidents><devices><enabled>1</enabled></devices>'''


class Box:
    """ a firewall with its files """
    def __init__(self, folder):
        self.state, self.generated, self.marker = folder / 'state', folder / 'generated', folder / 'mended'
        self.state.mkdir()
        self.generated.mkdir()
        self.policy = self.generated / 'policy.json'
        shutil.copy(render(folder, CONFIG.replace('</general>', '</general>' + MORE)), self.policy)
        self.env = dict(os.environ, BERGFRIED_POLICY=str(self.policy), BERGFRIED_STATE_DIR=str(self.state), BERGFRIED_MENDED=str(self.marker))

    def run(self, *command):
        done = subprocess.run([sys.executable, SCRIPT] + list(command), env=self.env, capture_output=True, text=True, timeout=100)
        assert 'Traceback' not in done.stderr, done.stderr
        return done.stdout

    def messages(self):
        db = sqlite3.connect(self.state / 'events.db')
        found = [x[0] for x in db.execute("SELECT detail FROM events WHERE layer = 'health' AND detail LIKE 'Stored files:%'")]
        db.close()
        return found


@pytest.fixture
def box(tmp_path):
    result = Box(tmp_path)
    assert result.run('compile').startswith('OK')
    result.run('collect')
    result.run('collect')
    assert result.messages() == []
    return result


def test_whole_files_only(tmp_path, monkeypatch):
    path = str(tmp_path / 'a' / 'x.json')
    files.write(path, {'a': 1}, 0o600, backup=True)
    assert json.load(open(path)) == json.load(open(path + '.bak')) == {'a': 1} and os.stat(path).st_mode & 0o777 == 0o600
    real = os.fsync

    def full(_):
        raise OSError(errno.ENOSPC, 'No space left on device')
    monkeypatch.setattr(os, 'fsync', full)
    with pytest.raises(OSError):
        files.write(path, {'b': 2})
    # the old content is still there and nothing is left behind
    assert json.load(open(path)) == {'a': 1} and sorted(os.listdir(tmp_path / 'a')) == ['x.json', 'x.json.bak']
    # what matters more than being whole after a power failure
    files.write(path, {'b': 2}, in_place=True)
    assert json.load(open(path)) == {'b': 2}
    with pytest.raises(OSError):
        files.write(path, 'x' * 100000, in_place=True)
    monkeypatch.setattr(os, 'fsync', real)


@pytest.mark.parametrize('kind', DAMAGE)
@pytest.mark.parametrize('name', ['events.db', 'incidents.db', 'pf_rules.json', 'enforce.json', 'dns_policies.json', 'status.json', 'collect_state.json', 'health.json', 'policy.json'])
def test_every_file(box, name, kind):
    """ after one minute everything is as before, and somebody hears about it """
    folder = box.generated if name == 'policy.json' else box.state
    before = (folder / name).read_bytes()
    (folder / name).write_bytes(DAMAGE[kind](before))
    if name.endswith('.db') and kind == 'empty':
        # for SQLite an empty file is an empty database
        box.run('collect')
        assert box.run('summary')
        return
    if name.endswith('.db'):
        # a page has seen it, or the firewall has just started
        assert 'repaired' in box.run('incidents' if name == 'incidents.db' else 'summary')
    assert box.run('collect').startswith('OK')
    assert len(box.messages()) == 1 and name in box.messages()[0]
    if name.endswith('.json') and name not in ('status.json', 'collect_state.json', 'health.json'):
        assert (folder / name).read_bytes() == before
    json.loads(box.run('summary')), json.loads(box.run('incidents')), json.loads(box.run('status'))
    assert box.run('collect').startswith('OK') and len(box.messages()) == 1
    assert (box.state / 'damaged' / name).exists()


def test_tables(box):
    """ a single wrong line, and pf loads no rules at all """
    table = [x for x in (box.state / 'tables').iterdir() if x.suffix == '.txt' and x.stat().st_size][0]
    before = table.read_bytes()
    for name, damage in (('quarantine.txt', b'\0' * 50), (str(table), before[:-3] + b'\0\0\0')):
        path = box.state / name
        path.write_bytes(damage)
        box.marker.write_text('')
        # at the start, before the rules are loaded
        box.run('mend')
        assert path.read_bytes() == b'' and not box.marker.exists(), name
        assert box.run('collect').startswith('OK')
        assert any(path.name in x for x in box.messages()) and box.marker.exists()
    assert table.read_bytes() == before


def test_isolated_devices_stay_isolated(tmp_path):
    from lib.quarantine import Quarantine
    now = time.time()
    make = lambda: Quarantine(str(tmp_path), {'enabled': True}, pfctl=None)  # noqa: E731
    item = make()
    item.hosts['10.0.0.9'] = {'since': now, 'until': now + 3600, 'reason': 'virus'}
    item.save()
    for damage in DAMAGE.values():
        (tmp_path / 'quarantine.json').write_bytes(damage((tmp_path / 'quarantine.json').read_bytes()))
        found = Mend(str(tmp_path), str(tmp_path / 'none'), marker=str(tmp_path / 'mended')).run()
        assert found == ['quarantine.json (from the second copy)']
        assert '10.0.0.9' in make().hosts


def test_busy_is_not_damaged(box):
    """ a locked database is not a damaged one """
    lock = sqlite3.connect(box.state / 'incidents.db', isolation_level=None)
    lock.execute('BEGIN EXCLUSIVE')
    box.marker.unlink()
    try:
        from lib import mend
        real = mend.sqlite3.connect
        mend.sqlite3.connect = lambda *a, **k: real(*a, **dict(k, timeout=.1))
        assert Mend(str(box.state), str(box.generated), marker=str(box.marker)).run() == []
    finally:
        mend.sqlite3.connect = real
        lock.close()


def test_space(tmp_path, monkeypatch):
    mb, gb = 1 << 20, 1 << 30
    assert space.level((30 * gb, 100 * gb)) == 'ok' and space.level((800 * mb, 100 * gb)) == 'warn' and space.level((100 * mb, 100 * gb)) == 'fail'
    # a small RAM disk for the logs
    assert space.level((200 * mb, 256 * mb)) == 'ok' and space.level((10 * mb, 256 * mb)) == 'fail' and space.level(None) == 'ok'
    # hardly any space: the event log stops growing, new events are still kept
    path = str(tmp_path / 'events.db')
    store = EventStore(path)
    store.add([{'time': 1000 + i, 'layer': 'pf', 'action': 'block', 'detail': 'x' * 200} for i in range(5000)])
    store.close()
    size = os.path.getsize(path)
    for i in range(12):
        store = EventStore(path, low=True)
        store.shrink()
        store.add([{'time': 9000 + i, 'layer': 'pf', 'action': 'block', 'detail': 'new %d' % i + 'y' * 200} for _ in range(300)])
        store.close()
    assert os.path.getsize(path) <= size * 1.05
    store = EventStore(path)
    assert store.search(hours=1, text='new 11', now=9100)[0] == 300
    store.close()


def test_full_disk(tmp_path):
    """ on a real one, where that is allowed: isolating, compiling and the event log go on """
    disk = tmp_path / 'disk'
    disk.mkdir()
    if os.geteuid() or subprocess.run(['mount', '-t', 'tmpfs', '-o', 'size=6m', 'tmpfs', str(disk)], capture_output=True).returncode:
        pytest.skip('no small disk here')
    try:
        box = Box(disk)
        assert box.run('compile').startswith('OK')
        box.run('collect')
        rules = (box.state / 'pf_rules.json').read_bytes()
        with open(disk / 'fill', 'wb', buffering=0) as handle:
            try:
                while True:
                    handle.write(b'x' * 4096)
            except OSError:
                pass
        assert box.run('collect').startswith('OK')
        box.run('compile')
        assert (box.state / 'pf_rules.json').read_bytes() == rules
        # a template of OPNsense that did not fit
        policy = box.policy.read_bytes()
        box.policy.write_bytes(policy[:99])
        assert box.run('collect').startswith('OK')
        assert box.policy.read_bytes() == policy
        os.unlink(disk / 'fill')
        for _ in range(3):
            assert box.run('collect').startswith('OK')
        assert box.run('compile').startswith('OK') and (box.state / 'pf_rules.json').read_bytes() == rules
    finally:
        subprocess.run(['umount', str(disk)], check=True)


def test_reason_reaches_the_page(box):
    """ configd replaces the output of a command that fails by "Execute error" """
    box.policy.write_bytes(b'{')
    done = subprocess.run([sys.executable, SCRIPT, 'compile'], env=box.env, capture_output=True, text=True)
    assert done.returncode == 0 and done.stdout.startswith('ERROR ')


def test_counters_are_no_message(box):
    (box.state / 'dpi_stats.json').write_bytes(b'{"star')
    box.run('collect')
    assert box.messages() == [] and not (box.state / 'dpi_stats.json').exists()


def test_silent_repair_is_reported(box):
    """ the event log repairs itself while it writes, before the next look at the files """
    (box.state / 'events.db').write_bytes(b'\0' * 9000)
    box.run('collect')
    box.run('collect')
    assert len(box.messages()) == 1 and 'events.db (the event log starts anew)' in box.messages()[0]
    box.run('collect')
    assert len(box.messages()) == 1


def test_statistics_of_unbound_cannot_be_read(box, monkeypatch, capsys):
    import bergfried
    from lib import behavior

    def broken(*_args, **_kwargs):
        raise RuntimeError('IO Error: Could not set lock')
    monkeypatch.setattr(behavior, 'check', broken)
    monkeypatch.setattr(bergfried, 'POLICY_FILE', str(box.policy))
    monkeypatch.setattr(bergfried, 'load_users', lambda: {})
    assert bergfried.main(['bergfried.py', 'behavior']) == 0 and capsys.readouterr().out.startswith('ERROR IO Error')


def test_statistics_of_unbound(tmp_path, monkeypatch):
    """ killed while it wrote: the logger of OPNsense ends at every start, or waits for ever """
    pytest.importorskip('duckdb')
    import bergfried
    from lib import report
    path = str(tmp_path / 'unbound.duckdb')
    subprocess.run([sys.executable, '-c', '''if True:
        import duckdb, os, sys
        db = duckdb.connect(sys.argv[1])
        db.execute('CREATE TABLE query (a INTEGER, b TEXT)')
        db.execute('CHECKPOINT')
        db.execute("INSERT INTO query SELECT range, 'x' || range FROM range(50000)")
        os._exit(9)''', path])
    data, wal = open(path, 'rb').read(), open(path + '.wal', 'rb').read()
    assert report.damage(path) is None and report.damage(str(tmp_path / 'none')) is None
    # in use by the logger: busy is not damaged
    writer = subprocess.Popen([sys.executable, '-c', 'import duckdb, sys, time; db = duckdb.connect(sys.argv[1]); print(1, flush=True); time.sleep(60)', path], stdout=subprocess.PIPE)
    writer.stdout.readline()
    with report._connection(path, .5) as db:
        assert db.connection is None and db.damage is None
    writer.kill()
    writer.wait()
    monkeypatch.setattr(report, 'UNBOUND_DB', path)
    monkeypatch.setattr(report.damage, '__defaults__', (path,))
    monkeypatch.setattr(bergfried, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(bergfried, 'MENDED', str(tmp_path / 'mended'))
    (tmp_path / 'state').mkdir()
    calls = []
    monkeypatch.setattr(bergfried, 'configctl', lambda *x: calls.append(x))
    for main, log in ((data, wal[:len(wal) // 2] + bytes(len(wal) // 2)), (b'', None), (bytes(len(data)), wal), (data[:len(data) // 2], None)):
        open(path, 'wb').write(main)
        if log:
            open(path + '.wal', 'wb').write(log)
        started = time.time()
        assert report.damage(path) and time.time() - started < 5
        assert bergfried.repair_statistics(str(tmp_path / 'no script')) == 'damaged, replaced'
        assert not os.path.exists(path) and not os.path.exists(path + '.wal') and calls.pop() == ('unbound', 'restart')
        assert 'unbound.duckdb' in (tmp_path / 'state' / 'mend.json').read_text()
    assert bergfried.repair_statistics() == 'started again'


def test_statistics_that_open_but_lost_their_end(tmp_path):
    """ as after the power failure on a real OPNsense: "Could not read enough bytes from file" at the start of the logger """
    duckdb = pytest.importorskip('duckdb')
    from lib import report
    path = str(tmp_path / 'unbound.duckdb')
    db = duckdb.connect(path)
    db.execute('CREATE TABLE query (time INTEGER, domain TEXT)')
    db.execute('CREATE TABLE client (ipaddr TEXT UNIQUE, hostname TEXT)')
    db.execute('CREATE VIEW v AS SELECT 1')
    db.execute("INSERT INTO client VALUES ('10.0.0.1', 'a')")
    db.execute('CHECKPOINT')
    db.execute("INSERT INTO query SELECT range, md5(range::TEXT) FROM range(300000)")
    db.execute('CHECKPOINT')
    db.close()
    assert report.unusable(path) is None
    data = open(path, 'rb').read()
    # such a file passes the look of every minute, not the one before the repair
    opened = 0
    for share in (.5, .6, .7, .8, .9, .95):
        open(path, 'wb').write(data[:int(len(data) * share)])
        opened += report.damage(path) is None
        assert report.unusable(path), share
    assert opened
    # in use, or a full disk: no reason to throw it away
    open(path, 'wb').write(data)
    writer = subprocess.Popen([sys.executable, '-c', 'import duckdb, sys, time; db = duckdb.connect(sys.argv[1]); print(1, flush=True); time.sleep(60)', path], stdout=subprocess.PIPE)
    writer.stdout.readline()
    assert report.unusable(path) is None
    writer.kill()
    writer.wait()
