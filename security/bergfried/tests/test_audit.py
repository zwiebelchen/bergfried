""" tools/audit.py: known vulnerabilities, without the network """
import json
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..', 'tools'))
import audit  # noqa: E402
import sbom  # noqa: E402


def test_closure():
    raw = '\n'.join(json.dumps(x) for x in (
        {'name': 'os-squid', 'version': '1', 'deps': {'squid': {'version': '7'}}}, {'name': 'squid', 'version': '7.7', 'deps': {'openssl': {}, 'squid': {}}},
        {'name': 'openssl', 'version': '3.5'}, {'name': 'other', 'version': '1'}))
    assert audit.closure({'os-squid', 'gone'}, audit.catalog(raw)) == ({'os-squid': '1', 'squid': '7.7', 'openssl': '3.5'}, {'gone'})
    assert {'opnsense', 'os-squid', 'os-clamav', 'dnsdist'} <= audit.needed() and not [x for x in audit.needed() if 'bergfried' in x]


def test_what_we_ship(tmp_path):
    (tmp_path / 'dnsdist-2.0.1.pkg').write_bytes(b'x')
    assert audit.foreign(sbom.build(str(tmp_path))) == {'dnsdist': '2.0.1'}


def test_results():
    def run(command, **_):
        bad = command[-1] == 'squid-7.7'
        return types.SimpleNamespace(returncode=int(bad), stderr='', stdout='squid-7.7 is vulnerable:\n  CVE: CVE-2026-1\n  CVE: CVE-2026-2\n' if bad else '')
    assert audit.audit({'squid': '7.7', 'openssl': '3.5'}, run) == [('squid-7.7', 'CVE-2026-1, CVE-2026-2')]
    asked = []

    def ask(url, data):
        asked.append(json.loads(data))
        return b'{"vulns": [{"id": "OSV-1", "summary": "overflow"}]}'
    assert audit.commit(ask)[0].endswith('OSV-1 overflow') and len(asked[0]['commit']) == 40
    assert audit.commit(lambda *_: b'{}') == []
