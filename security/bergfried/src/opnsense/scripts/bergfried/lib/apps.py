"""
    Copyright (c) 2026 The Bergfried Project
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    Application overview of the dashboard: which applications are used, by
    whom, and which names belong to none of them. Source is the query log of
    Unbound and the application catalog (os-bergfried-appcontrol).

    A DNS query is not a connection and says nothing about the amount of
    data. Names without an application are candidates for own objects or the
    catalog; shared infrastructure is marked, blocking it breaks other sites.
"""
import json
import os
import time

DATA_DIR = '/usr/local/opnsense/data/bergfried'
SESSIONS_FILE = '/var/db/bergfried/identity/sessions.json'
# names below which everybody registers his own domain
SECOND_LEVEL = {'co', 'com', 'net', 'org', 'ac', 'gov', 'edu', 'or', 'ne', 'go'}
INFRASTRUCTURE = {
    'akadns.net', 'akamai.net', 'akamaiedge.net', 'akamaihd.net', 'akamaized.net', 'amazonaws.com', 'apple.com',
    'azure.com', 'azureedge.net', 'azurefd.net', 'cloudflare.com', 'cloudflare.net', 'cloudfront.net', 'digicert.com',
    'edgekey.net', 'edgesuite.net', 'fastly.net', 'fastlylb.net', 'google.com', 'googleapis.com', 'googleusercontent.com',
    'gstatic.com', 'gvt1.com', 'gvt2.com', 'letsencrypt.org', 'live.com', 'microsoft.com', 'msftncsi.com', 'msedge.net',
    'ntp.org', 'office.com', 'office.net', 'sectigo.com', 'trafficmanager.net', 'ubuntu.com', 'windows.com', 'windows.net',
    'windowsupdate.com', 'mozilla.com', 'mozilla.net', 'mozilla.org', 'debian.org',
}
LOCAL = ('arpa', 'local', 'lan', 'internal', 'intern', 'home', 'localdomain', 'localhost', 'test', 'invalid')


def registered_domain(name):
    """ example.co.uk for www.example.co.uk; close enough for a list to look at """
    labels = name.split('.')
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


class Catalog:
    def __init__(self, data_dir=None):
        data_dir = data_dir or os.environ.get('BERGFRIED_APP_DATA', DATA_DIR)
        self.items, self.groups = {}, {}
        self.exact, self.wild = {}, {}
        try:
            with open(os.path.join(data_dir, 'catalog', 'app.json')) as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return
        self.items, self.groups = data.get('items', {}), data.get('groups', {})
        broad = set(data.get('broad', []))
        # single applications win over collections ("AI services"), smaller lists over larger ones
        lists = []
        for key in self.items:
            try:
                with open(os.path.join(data_dir, 'apps', '%s.txt' % key)) as handle:
                    lists.append((key in broad, key, [x.strip().lower() for x in handle if x.strip()]))
            except OSError:
                continue
        for _, key, names in sorted(lists, key=lambda x: (x[0], len(x[2]), x[1])):
            for name in names:
                if name.startswith('*.'):
                    self.wild.setdefault(name[2:], key)
                else:
                    self.exact.setdefault(name, key)

    def find(self, name):
        """ the most specific entry decides """
        if name in self.exact:
            return self.exact[name]
        labels = name.split('.')
        for i in range(len(labels) - 1):
            key = self.wild.get('.'.join(labels[i:]))
            if key:
                return key
        return None


def app_report(hours, db_path=None, now=None, catalog=None, sessions_file=SESSIONS_FILE, limit=40):
    from .report import UNBOUND_DB, _connection, _rows
    db_path = db_path or UNBOUND_DB
    catalog = catalog or Catalog()
    result = {'available': False, 'installed': bool(catalog.items), 'apps': [], 'unknown': [], 'share': 0}
    if not catalog.items or not os.path.isfile(db_path):
        return result
    since = int(now or time.time()) - int(hours) * 3600
    with _connection(db_path) as db:
        con = db.connection
        if con is None or not _rows(con, "SELECT table_name FROM information_schema.tables WHERE table_name = 'query'", []):
            return result
        rows = _rows(con, """
            SELECT domain, client, COUNT(*) AS cnt, COUNT(CASE WHEN action = 1 THEN 1 END) AS blocked
            FROM query WHERE time >= ? AND type IN ('A', 'AAAA', 'HTTPS') GROUP BY domain, client""", [since])
        hosts = {}
        if _rows(con, "SELECT table_name FROM information_schema.tables WHERE table_name = 'client'", []):
            hosts = {x['ipaddr']: x['hostname'] for x in _rows(con, "SELECT ipaddr, hostname FROM client", [])}
    try:
        with open(sessions_file) as handle:
            users = {k: v.get('user') for k, v in json.load(handle).items()}
    except (OSError, ValueError, AttributeError):
        users = {}
    apps, unknown, found = {}, {}, {}
    total = known = 0
    for row in rows:
        name = str(row['domain'] or '').lower().rstrip('.')
        if row['client'] in ('127.0.0.1', '::1') or '.' not in name or name.rsplit('.', 1)[1] in LOCAL:
            continue
        if name not in found:
            found[name] = catalog.find(name)
        key = found[name]
        count, blocked = int(row['cnt']), int(row['blocked'])
        total += count
        if key:
            known += count
            item = apps.setdefault(key, {'queries': 0, 'blocked': 0, 'clients': {}})
        elif blocked == count:
            continue        # advertising and the like, somebody decided about it already
        else:
            item = unknown.setdefault(registered_domain(name), {'queries': 0, 'blocked': 0, 'clients': {}})
        item['queries'] += count
        item['blocked'] += blocked
        item['clients'][row['client']] = item['clients'].get(row['client'], 0) + count

    def clients(item):
        return [{'client': x, 'name': users.get(x) or hosts.get(x) or '', 'queries': n}
                for x, n in sorted(item['clients'].items(), key=lambda x: (-x[1], x[0]))[:10]]

    def order(item):
        return -len(item[1]['clients']), -item[1]['queries'], item[0]
    result.update(
        available=True,
        share=round(100 * known / total) if total else 0,
        apps=[{'key': k, 'name': catalog.items[k], 'group': catalog.groups.get(k, ''), 'queries': v['queries'],
               'blocked': v['blocked'], 'client_count': len(v['clients']), 'clients': clients(v)}
              for k, v in sorted(apps.items(), key=order)[:limit]],
        unknown=[{'domain': k, 'queries': v['queries'], 'client_count': len(v['clients']), 'clients': clients(v),
                  'shared': k in INFRASTRUCTURE}
                 for k, v in sorted(unknown.items(), key=lambda x: (x[0] in INFRASTRUCTURE,) + order(x))[:limit]])
    return result
