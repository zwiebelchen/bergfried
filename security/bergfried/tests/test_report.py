"""
Tests for the dashboard data (lib/report.py) with a small Unbound query log
in duckdb and a fake pfctl.
"""
import json
import os
import sys
import time

import pytest

duckdb = pytest.importorskip('duckdb')

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))

from lib.report import dns_report, dpi_report, forwarder_hint, pf_report  # noqa: E402

NOW = 1797900000


@pytest.fixture
def query_db(tmp_path):
    path = str(tmp_path / 'unbound.duckdb')
    con = duckdb.connect(path)
    con.execute("""CREATE TABLE query (uuid UUID, time INTEGER, client TEXT, family TEXT, type TEXT, domain TEXT,
                   action INTEGER, source INTEGER, blocklist TEXT, rcode INTEGER, resolve_time_ms INTEGER,
                   dnssec_status INTEGER, ttl INTEGER)""")
    con.execute("CREATE TABLE client (ipaddr TEXT UNIQUE, hostname TEXT)")
    con.execute("INSERT INTO client VALUES ('192.168.40.20', 'laptop.lan')")
    rows = []
    for i in range(300):
        rows.append((NOW - 600 - i, '192.168.40.50', 'example.com', 0, None))      # forwarder
    for i in range(50):
        rows.append((NOW - 300 - i, '192.168.40.20', 'ads.example.net', 1, 'Bergfried: Ad blocking (ads:multi)'))
    for i in range(20):
        rows.append((NOW - 200 - i, '192.168.40.20', 'tracker.example', 1, 'hgz002'))   # OPNsense blocklist
    rows.append((NOW - 3 * 86400, '192.168.40.99', 'old.example', 1, 'Bergfried: old'))  # outside the window
    for t, client, domain, action, bl in rows:
        con.execute("INSERT INTO query VALUES (uuid(), ?, ?, 'IPv4', 'A', ?, ?, 0, ?, 0, 1, 0, 60)",
                    [t, client, domain, action, bl])
    con.close()
    return path


def test_dns_report(query_db):
    report = dns_report(24, query_db, now=NOW)
    assert report['available'] is True
    assert report['totals'] == {'queries': 370, 'blocked': 70, 'bergfried': 50, 'clients': 2}
    assert report['top_blocked'][0] == {'domain': 'ads.example.net', 'count': 50,
                                        'blocklist': 'Bergfried: Ad blocking (ads:multi)', 'bergfried': True}
    clients = {c['client']: c for c in report['top_clients']}
    assert clients['192.168.40.20'] == {'client': '192.168.40.20', 'hostname': 'laptop.lan', 'total': 70,
                                        'blocked': 70}
    assert report['by_policy'] == [{'label': 'Bergfried: Ad blocking (ads:multi)', 'count': 50}]
    assert sum(x['total'] for x in report['series']) == 370
    assert report['forwarder_hint'] == {'client': '192.168.40.50', 'hostname': '', 'share': 81}


def test_dns_report_without_log(tmp_path):
    report = dns_report(24, str(tmp_path / 'missing.duckdb'))
    assert report['available'] is False and 'error' in report


def test_forwarder_hint_thresholds():
    assert forwarder_hint([{'client': '10.0.0.1', 'hostname': '', 'total': 50}], 100) is None   # too few
    assert forwarder_hint([{'client': '127.0.0.1', 'hostname': '', 'total': 900}], 1000) is None  # firewall
    assert forwarder_hint([{'client': '10.0.0.1', 'hostname': '', 'total': 500}], 1000) is None  # 50 %


def test_pf_report(tmp_path):
    rules = tmp_path / 'pf_rules.json'
    rules.write_text(json.dumps({'rules': [{'table': 'bergfried_0123abcd', 'uuid': 'u1'}]}))
    pfctl = tmp_path / 'pfctl'
    pfctl.write_text("""#!/bin/sh
cat <<'OUT'
block drop in log quick on vtnet0 inet from <bergfried_0123abcd> to any label "abc"
  [ Evaluations: 100       Packets: 10        Bytes: 600         States: 0     ]
  [ Inserted: uid 0 pid 1 State Creations: 0     ]
block drop in log quick on vtnet0 inet6 from <bergfried_0123abcd> to any label "abc"
  [ Evaluations: 50        Packets: 5         Bytes: 400         States: 0     ]
pass in quick on vtnet1 inet from any to any label "def"
  [ Evaluations: 9         Packets: 999       Bytes: 9999        States: 9     ]
OUT
""")
    pfctl.chmod(0o755)
    assert pf_report(str(rules), str(pfctl)) == {'u1': {'packets': 15, 'bytes': 1000, 'states': 0}}


def test_pf_report_with_dpi_tables(tmp_path):
    rules = tmp_path / 'pf_rules.json'
    rules.write_text(json.dumps({'rules': [{'table': 'bergfried_0123abcd', 'uuid': 'u1'}]}))
    dpi_rules = tmp_path / 'dpi_rules.json'
    dpi_rules.write_text(json.dumps({'rules': [{'table': 'bergfried_dpi_0123456789abcdef', 'uuid': 'u2'}]}))
    pfctl = tmp_path / 'pfctl'
    pfctl.write_text("""#!/bin/sh
cat <<'OUT'
block drop in log quick on vtnet1 inet from 192.168.1.0/24 to <bergfried_dpi_0123456789abcdef> label "x"
  [ Evaluations: 100       Packets: 7         Bytes: 700         States: 0     ]
OUT
""")
    pfctl.chmod(0o755)
    result = pf_report([str(rules), str(dpi_rules), str(tmp_path / 'missing.json')], str(pfctl))
    assert result == {'u2': {'packets': 7, 'bytes': 700, 'states': 0}}


def test_dpi_report(tmp_path):
    assert dpi_report(str(tmp_path / 'missing.json')) == {'available': False}
    stats = tmp_path / 'dpi_stats.json'
    stats.write_text(json.dumps({'started': 1, 'flows': 6, 'blocked': 2, 'license': 'lgpl', 'clients': [
        {'client': '10.0.0.1', 'protocol': 'BitTorrent', 'flows': 3, 'blocked': 2},
        {'client': '10.0.0.2', 'protocol': 'BitTorrent', 'flows': 1, 'blocked': 0},
        {'client': '10.0.0.1', 'protocol': 'HTTP', 'flows': 2, 'blocked': 0},
    ]}))
    result = dpi_report(str(stats))
    assert result['available'] and result['flows'] == 6 and result['blocked'] == 2
    assert result['top_protocols'][0] == {'protocol': 'BitTorrent', 'flows': 4, 'blocked': 2, 'clients': 2}
