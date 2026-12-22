"""
Application overview: DNS query log against the catalog of
os-bergfried-appcontrol from the same repository.
"""
import json
import os
import sys

import pytest

duckdb = pytest.importorskip('duckdb')

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))

from lib.apps import Catalog, app_report, registered_domain  # noqa: E402

DATA = os.path.join(HERE, '..', '..', 'bergfried-appcontrol', 'src', 'opnsense', 'data', 'bergfried')
NOW = 1797900000


def test_catalog():
    catalog = Catalog(DATA)
    for name, key in (('www.youtube.com', 'youtube'), ('eu.teams.microsoft.com', 'teams'), ('chatgpt.com', 'openai'),
                      ('firma.sharepoint.com', 'sharepoint'), ('web.whatsapp.com', 'whatsapp'), ('www.microsoft.com', None),
                      ('github.com', 'github'), ('claude.ai', 'anthropic'), ('com', None)):
        assert catalog.find(name) == key, name


def test_registered_domain():
    assert registered_domain('a.b.example.de') == 'example.de' and registered_domain('www.bbc.co.uk') == 'bbc.co.uk'


def test_report(tmp_path):
    path = str(tmp_path / 'unbound.duckdb')
    con = duckdb.connect(path)
    con.execute("CREATE TABLE query (time INTEGER, client TEXT, type TEXT, domain TEXT, action INTEGER, blocklist TEXT)")
    con.execute("CREATE TABLE client (ipaddr TEXT UNIQUE, hostname TEXT)")
    con.execute("INSERT INTO client VALUES ('192.168.40.20', 'laptop.lan'), ('192.168.40.21', 'pc.lan')")
    for client, domain, action, count in (
            ('192.168.40.20', 'www.youtube.com', 0, 5), ('192.168.40.21', 'rr3---sn-4g5e.googlevideo.com', 0, 3),
            ('192.168.40.20', 'www.dropbox.com', 1, 4), ('192.168.40.20', 'www.example.de', 0, 6),
            ('192.168.40.21', 'cdn.example.de', 0, 2), ('192.168.40.20', 'x.cloudfront.net', 0, 50),
            ('192.168.40.20', 'ads.tracker.example', 1, 9), ('192.168.40.20', 'printer.lan', 0, 9),
            ('127.0.0.1', 'www.youtube.com', 0, 99), ('192.168.40.20', 'Evil"><b>.example.org', 0, 1)):
        for _ in range(count):
            con.execute("INSERT INTO query VALUES (?, ?, 'A', ?, ?, NULL)", [NOW - 60, client, domain, action])
    con.execute("INSERT INTO query VALUES (?, '192.168.40.20', 'A', 'www.netflix.com', 0, NULL)", [NOW - 90000])
    con.close()
    sessions = tmp_path / 'sessions.json'
    sessions.write_text(json.dumps({'192.168.40.21': {'user': 'jdoe'}}))
    report = app_report(24, path, now=NOW, catalog=Catalog(DATA), sessions_file=str(sessions))
    apps = {x['key']: x for x in report['apps']}
    assert list(apps) == ['youtube', 'dropbox']
    assert apps['youtube']['queries'] == 8 and apps['youtube']['client_count'] == 2
    assert [x['name'] for x in apps['youtube']['clients']] == ['laptop.lan', 'jdoe']
    assert apps['dropbox']['blocked'] == 4
    # shared infrastructure last, completely blocked and local names not at all
    assert [(x['domain'], x['queries'], x['shared']) for x in report['unknown']] == [
        ('example.de', 8, False), ('example.org', 1, False), ('cloudfront.net', 50, True)]
    assert report['share'] == 15


def test_not_installed(tmp_path):
    report = app_report(24, str(tmp_path / 'missing'), catalog=Catalog(str(tmp_path)))
    assert report['available'] is False and report['installed'] is False
