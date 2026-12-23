"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Facts for an audit: which protections are on and did they work all the time, what
    was blocked, who changed what, which known holes are open. The page puts them next
    to the requirements they are evidence for. It does not say that a requirement is
    met: most of them are also about people and written rules.
"""
import os
import time

from .events import EventStore
from .history import History
from .vulnerabilities import Vulnerabilities


def _on(node, name='enabled'):
    return str((node or {}).get(name)) == '1'


class Compliance:
    def __init__(self, policy, state_dir, health, days=30, now=None, history=None):
        self.policy, self.state_dir, self.now = policy, state_dir, now or time.time()
        # older events are gone, a report must not pretend to know about them
        self.days = max(1, min(int(days), policy['logging']['retention']))
        self.checks = {k: v for k, v in (health.get('checks') or {}).items()}
        self.history = history or History(state_dir)

    def _state(self, wanted, check=None, partly=False):
        """ on, partly, off or broken """
        if not wanted:
            return 'off'
        if check and (self.checks.get(check) or {}).get('failed'):
            return 'broken'
        return 'partly' if partly else 'on'

    def protections(self):
        p, x = self.policy, self.policy.get('extensions') or {}
        active = p['enabled']
        security = [y for y in p.get('security') or [] if y['enabled']] if active else []
        ips = [y for y in security if y.get('ips') and y['ips'] != 'off']
        ids = p.get('ids') or {}
        tls, html = x.get('BergfriedTls') or {}, x.get('BergfriedHtmlFilter') or {}
        rules = p.get('dlp') or []
        devices = p.get('devices') or {}
        central = x.get('BergfriedCentral') or {}
        return [
            {'id': 'policies', 'state': self._state(security or p['policies'] and active), 'number': len(security) + len([y for y in p['policies'] if y['enabled']])},
            {'id': 'users', 'state': self._state(_on(x.get('BergfriedIdentity')), partly=not any(y.get('users') for y in security)), 'number': len([y for y in security if y.get('users')])},
            {'id': 'dns', 'state': self._state(active and p['enforce']['enabled'])},
            {'id': 'threat', 'state': self._state(active and p['threat']['enabled']), 'number': len(p['threat']['lists'])},
            {'id': 'ips', 'state': self._state(ips and ids.get('enabled'), 'Intrusion prevention', partly=ids.get('mode') == 'pcap' or not any(y.get('ips_mode') == 'protect' for y in ips)), 'number': len(ips)},
            {'id': 'tls', 'state': self._state(_on(tls), 'TLS inspection')},
            {'id': 'malware', 'state': self._state('Malware scan' in self.checks, 'Malware scan')},
            {'id': 'sandbox', 'state': self._state(_on(x.get('BergfriedSandbox')))},
            {'id': 'web', 'state': self._state(any(y.get('entries') or y.get('urls') for y in security) or _on(html), 'HTML filter' if _on(html) else None)},
            {'id': 'cloud', 'state': self._state(_on(x.get('BergfriedCloud')))},
            {'id': 'dlp', 'state': self._state(rules, 'Data loss prevention', partly=not any(y['action'] == 'block' for y in rules)), 'number': len(rules)},
            {'id': 'waf', 'state': self._state(_on(x.get('BergfriedWaf')), 'Web application firewall')},
            {'id': 'devices', 'state': self._state(devices.get('enabled'), partly=devices.get('approval') == 'off')},
            {'id': 'quarantine', 'state': self._state(p['quarantine']['enabled'])},
            {'id': 'log', 'state': 'on' if p['logging']['syslog'] else 'partly', 'number': p['logging']['retention']},
            {'id': 'alarm', 'state': self._state(p['mail']['enabled'] and p['mail']['recipients'], partly=not p['mail']['failures'])},
            {'id': 'central', 'state': self._state(bool(central))},
        ]

    def events(self):
        store = EventStore(os.path.join(self.state_dir, 'events.db'))
        since = self.now - self.days * 86400
        try:
            numbers = {}
            for layer, action, count in store.db.execute('SELECT layer, action, COUNT(*) FROM events WHERE time >= ? GROUP BY 1, 2', (since,)):
                numbers.setdefault(layer, {})[action] = count
            failures = [{'time': x[0], 'detail': x[1], 'action': x[2]} for x in store.db.execute(
                "SELECT time, detail, action FROM events WHERE layer = 'health' AND time >= ? ORDER BY time DESC LIMIT 200", (since,))]
            first = store.db.execute('SELECT MIN(time) FROM events').fetchone()[0]
        finally:
            store.close()
        return numbers, failures, first

    def build(self):
        numbers, failures, first = self.events()
        since = self.now - self.days * 86400
        versions = [x for x in self.history.list()['versions'] if x['time'] >= since]
        holes = [y for x in Vulnerabilities(self.state_dir).report(self.now)['hosts'] for y in x['findings']]
        return {
            'now': self.now, 'since': since, 'days': self.days, 'hostname': self.policy.get('hostname') or '', 'first_event': first,
            'protections': self.protections(), 'numbers': numbers, 'failures': failures,
            'changes': versions[:200], 'changes_total': len(versions),
            'vulnerabilities': {'total': len(holes), 'exploited': len([x for x in holes if x['exploited']]),
                                'open': len([x for x in holes if x['exploited'] and x['cover'] != 'block'])},
        }
