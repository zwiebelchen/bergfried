"""
The commands of the programs, as configd calls them
"""
import ast
import glob
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SECURITY = os.path.join(HERE, '..', '..')
PROGRAMS = sorted(glob.glob(os.path.join(SECURITY, '*', 'src', 'opnsense', 'scripts', '**', '*.py'), recursive=True))


@pytest.mark.parametrize('filename', PROGRAMS, ids=lambda x: os.path.relpath(x, SECURITY).replace('src/opnsense/scripts/', ''))
def test_no_hidden_names(filename):
    """ an import inside of a function hides the global of that name in the whole function, also above it """
    tree = ast.parse(open(filename).read())
    names = {x.name for x in tree.body if isinstance(x, (ast.FunctionDef, ast.ClassDef))}
    names |= {(y.asname or y.name).split('.')[0] for x in tree.body if isinstance(x, (ast.Import, ast.ImportFrom)) for y in x.names}
    for function in (x for x in ast.walk(tree) if isinstance(x, ast.FunctionDef)):
        for x in ast.walk(function):
            if isinstance(x, (ast.Import, ast.ImportFrom)):
                hidden = names & {(y.asname or y.name).split('.')[0] for y in x.names}
                assert not hidden, '%s() line %d: %s' % (function.name, x.lineno, hidden)


def test_collect(tmp_path):
    """ every minute: events, monitoring of the protections """
    import re
    source = os.path.join(SECURITY, 'bergfried', 'src', 'opnsense', 'scripts', 'bergfried', 'bergfried.py')
    text = open(source).read()
    assert re.search(r"(?m)^POLICY_FILE|import.*POLICY_FILE", text)
    code = """
import sys
sys.path.insert(0, %r)
import bergfried
called = []
bergfried.load_policy = lambda x: {}
bergfried.collect = lambda x, **k: called.append(1) or []
bergfried.STATE_DIR = bergfried.POLICY_FILE = %r
assert bergfried.main(['bergfried.py', 'collect']) == 0 and called
""" % (os.path.dirname(source), str(tmp_path))
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_minute_of_the_installation(tmp_path):
    """ cron already runs, the settings are not written yet: no error in the log """
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'scripts', 'bergfried', 'bergfried.py')
    done = subprocess.run([sys.executable, script, 'collect'], capture_output=True, text=True, env=dict(os.environ, BERGFRIED_STATE_DIR=str(tmp_path), BERGFRIED_POLICY=str(tmp_path / 'none.json')))
    assert done.returncode == 0 and done.stdout == 'OK not set up yet\n', done.stdout + done.stderr


def test_quic_on_other_ports(tmp_path, monkeypatch):
    """ one restart of Suricata for the new setting, and none after that """
    monkeypatch.syspath_prepend(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'scripts', 'bergfried'))
    import bergfried
    yaml, ports, calls = tmp_path / 'suricata.yaml', tmp_path / 'conf.d' / 'bergfried.yaml', []

    def configctl(*args):
        calls.append(args)
        if args[0] == 'template' and included:
            yaml.write_text('include:\n  - %s\n' % ports)
    included = False
    monkeypatch.setattr(bergfried, 'SURICATA_YAML', str(yaml))
    monkeypatch.setattr(bergfried, 'SURICATA_PORTS', str(ports))
    monkeypatch.setattr(bergfried, 'configctl', configctl)
    monkeypatch.setattr(bergfried, 'load_policy', lambda _: {'sni_layer': True})
    monkeypatch.setattr(bergfried.subprocess, 'run', lambda *_, **__: type('Done', (), {'returncode': 0}))
    bergfried.quic_ports()
    assert not calls and not ports.exists()             # the intrusion detection was never set up
    yaml.write_text('%YAML 1.1\n')
    bergfried.quic_ports()
    assert calls == [('template', 'reload', 'OPNsense/IDS')] and 'quic.detection-ports.dp' in ports.read_text()
    included = True
    bergfried.quic_ports()
    assert calls[-1] == ('ids', 'restart') and len(calls) == 3
    bergfried.quic_ports()
    assert len(calls) == 3
