"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Suspicious behaviour of clients, found in the DNS log of Unbound. No list
    knows a new control server, but malware gives itself away:

      beacon   asks for the same name at even intervals for hours, and hardly
               another client knows the name
      tunnel   very many long, always different names below one domain: data
               are hidden in the names
      dga      very many domains that do not exist: malware computes names and
               tries where its server is

    These are hints, nothing is blocked: a heating control reports at even
    intervals as well. Every hit is an event of the layer "behavior".
"""
import json
import os
import statistics
import time

from .report import UNBOUND_DB, _connection, _rows

HOUR = 3600
# beacon: at least so many contacts over so many hours, so many of them on time
CONTACTS, SPAN, ON_TIME, TOLERANCE = 12, 4 * HOUR, 0.8, 0.1
FAMILIAR = 3            # names more clients know are ordinary
TUNNEL_NAMES, TUNNEL_LENGTH = 100, 25
DGA_DOMAINS = 40
REPEAT = {'beacon': 7 * 24 * HOUR, 'tunnel': 24 * HOUR, 'dga': 24 * HOUR}

# operating systems and time servers, they ask at even intervals by design
KNOWN = {
    'ntp.org', 'microsoft.com', 'windows.com', 'windowsupdate.com', 'windows.net', 'msftconnecttest.com', 'msftncsi.com', 'office.com',
    'office365.com', 'live.com', 'azure.com', 'apple.com', 'icloud.com', 'aaplimg.com', 'google.com', 'gstatic.com', 'googleapis.com',
    'android.com', 'mozilla.com', 'mozilla.org', 'mozilla.net', 'firefox.com', 'ubuntu.com', 'debian.org', 'fedoraproject.org', 'opnsense.org',
    'freebsd.org', 'whatsapp.net', 'whatsapp.com', 'facebook.com', 'amazon.com', 'spotify.com', 'cloudflare.com', 'digicert.com', 'lencr.org',
}
# reputation services ask with long, always different names
REPUTATION = {
    'arpa', 'spamhaus.org', 'spamhaus.net', 'sophosxl.net', 'sophos.com', 'mcafee.com', 'trendmicro.com', 'e5.sk', 'eset.com', 'surbl.org',
    'uribl.com', 'sorbs.net', 'dnswl.org', 'cymru.com', 'senderbase.org', 'barracudacentral.org', 'spamcop.net', 'abuseat.org', 'mailspike.net',
    'bitdefender.net', 'kaspersky.com', 'kaspersky-labs.com', 'avast.com', 'avira.com', 'webcfs00.com', 'fortinet.net', 'fortiguard.net',
}
LOCAL = ('local', 'lan', 'home', 'internal', 'intern', 'localdomain', 'arpa', 'fritz.box')
SECOND_LEVEL = {'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go'}


def registered(name):
    """ the domain somebody registered: example.co.uk for a.b.example.co.uk """
    labels = name.rstrip('.').lower().split('.')
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    return '.'.join(labels[-size:])


def _below(name, domains):
    labels = name.split('.')
    return any('.'.join(labels[i:]) in domains for i in range(len(labels)))


def _local(name):
    return '.' not in name or name.endswith(tuple('.' + x for x in LOCAL))


def even(times):
    """ :return: (interval, contacts, span) or None """
    contacts = []
    for value in sorted(times):
        # A, AAAA and HTTPS are asked together
        if not contacts or value - contacts[-1] > 5:
            contacts.append(value)
    if len(contacts) < CONTACTS or contacts[-1] - contacts[0] < SPAN:
        return None
    pauses = [b - a for a, b in zip(contacts, contacts[1:])]
    middle = statistics.median(pauses)
    if middle < 30:
        return None
    on_time = sum(1 for x in pauses if abs(x - middle) <= max(5, middle * TOLERANCE))
    return (middle, len(contacts), contacts[-1] - contacts[0]) if on_time >= ON_TIME * len(pauses) else None


def duration(seconds):
    if seconds < 90:
        return '%d seconds' % seconds
    return '%d minutes' % round(seconds / 60) if seconds < 90 * 60 else '%.1f hours' % (seconds / 3600)


def find(connection, now, ignore=()):
    """ :return: [(kind, client, domain, detail, severity)] """
    ignore = set(ignore)
    result = []
    rows = _rows(connection, """
        SELECT client, domain, list(time) AS times FROM query
        WHERE time >= ? AND action = 0 AND domain NOT IN (
            SELECT domain FROM query WHERE time >= ? GROUP BY domain HAVING COUNT(DISTINCT client) > ?)
        GROUP BY client, domain HAVING COUNT(*) BETWEEN ? AND 20000""",
                 [int(now - 24 * HOUR), int(now - 24 * HOUR), FAMILIAR, CONTACTS])
    for row in rows:
        name = row['domain'].rstrip('.').lower()
        if _local(name) or _below(name, KNOWN | REPUTATION | ignore):
            continue
        found = even(row['times'])
        if found:
            result.append(('beacon', row['client'], name, 'contacts %s every %s for %s (%d times)' % (
                name, duration(found[0]), duration(found[2]), found[1]), 3))
    names, missing = {}, {}
    for row in _rows(connection, """
            SELECT client, domain, MIN(rcode) AS rcode FROM query WHERE time >= ? AND action = 0 GROUP BY client, domain""",
                     [int(now - HOUR)]):
        name = row['domain'].rstrip('.').lower()
        if _local(name) or _below(name, REPUTATION | ignore):
            continue
        domain = registered(name)
        if row['rcode'] == 3:
            missing.setdefault(row['client'], set()).add(domain)
        if len(name) > len(domain):
            names.setdefault((row['client'], domain), []).append(len(name) - len(domain) - 1)
    for (client, domain), lengths in names.items():
        if len(lengths) >= TUNNEL_NAMES and statistics.median(lengths) >= TUNNEL_LENGTH:
            result.append(('tunnel', client, domain, 'asked for %d different long names below %s within an hour, possibly a DNS tunnel' % (
                len(lengths), domain), 2))
    for client, domains in missing.items():
        if len(domains) >= DGA_DOMAINS:
            result.append(('dga', client, '', 'asked for %d domains that do not exist within an hour, such as %s' % (
                len(domains), ', '.join(sorted(domains)[:3])), 2))
    return result


def check(policy, state_dir, users=None, db_path=UNBOUND_DB, now=None):
    """ :return: new events, each finding once within REPEAT """
    now = now or time.time()
    settings = policy['behavior']
    if not (policy['enabled'] and settings['enabled']) or not os.path.isfile(db_path):
        return []
    state_file = os.path.join(state_dir, 'behavior.json')
    try:
        with open(state_file) as handle:
            reported = {k: v for k, v in json.load(handle).items() if now - v < max(REPEAT.values())}
    except (OSError, ValueError, AttributeError):
        reported = {}
    forwarders = set(policy['dns_forwarders'])
    with _connection(db_path) as db:
        if db.connection is None:
            return []
        found = find(db.connection, now, set(settings['ignore']) | set(policy['allowlist']))
    events = []
    for kind, client, domain, detail, severity in found:
        key = '%s %s %s' % (kind, client, domain)
        # a forwarder asks for all clients behind it
        if client in forwarders or client in ('127.0.0.1', '::1') or now - reported.get(key, 0) < REPEAT[kind]:
            continue
        reported[key] = now
        user = (users or {}).get(client)
        events.append({'time': now, 'layer': 'behavior', 'action': 'alert', 'src': client, 'dst': domain or None, 'detail': detail,
                       'severity': severity, 'user': user.get('user') if isinstance(user, dict) else None})
    with open(state_file + '.tmp', 'w') as handle:
        json.dump(reported, handle)
    os.replace(state_file + '.tmp', state_file)
    return events
