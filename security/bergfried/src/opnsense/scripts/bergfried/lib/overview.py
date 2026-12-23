"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Who is protected by what? The settings are spread over several pages, each
    with its own idea of "for whom". This answers the question the other way
    round: for every internal network and every device the filter service has
    seen, which protection applies, and why one does not.

    Nothing is guessed from the settings alone where a state file tells
    whether the part really runs.
"""
import ipaddress
import json
import os
import time

from . import devices as inventory

HTML_STATS = '/var/db/bergfried-htmlfilter/stats/stats.json'
TUNNELS = ('openvpn', 'wireguard', 'enc0')
KEYS = ['ads', 'apps', 'threat', 'dns', 'decrypt', 'html', 'malware', 'attacks', 'search']


def _json(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _inside(address, networks):
    """ [] is everybody, None (unknown) nobody """
    if networks is None:
        return False
    return not networks or any(address in ipaddress.ip_network(x, strict=False) for x in networks)


def in_table(address, lines):
    """ pf table with negated entries: the longest prefix decides """
    best = None
    for line in lines:
        text = line.strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text.lstrip('! '), strict=False)
        except ValueError:
            continue
        if network.version == address.version and address in network and (best is None or network.prefixlen > best[0]):
            best = (network.prefixlen, not text.startswith('!'))
    return bool(best and best[1])


class Overview:
    def __init__(self, policy, resolver, state_dir, users=None, html_stats=HTML_STATS, now=None):
        self.policy = policy
        self.resolver = resolver
        self.now = now or time.time()
        self.state_dir = state_dir
        self.users = users or {}
        self.tls = _json(os.path.join(state_dir, 'tls_status.json'))
        self.health = _json(os.path.join(state_dir, 'health.json'))
        # what the watchdog found out: switched on, but does not work
        self.failed = {k: v.get('detail', '') for k, v in (self.health.get('checks') or {}).items() if v.get('failed')}
        self.inspection = _json(os.path.join(state_dir, 'inspection', 'state.json'))
        self.stats = _json(html_stats)
        extensions = policy.get('extensions', {})
        self.html = extensions.get('BergfriedHtmlFilter') or {}
        # the service writes its statistics every 30 seconds
        self.html_runs = self.now - float(self.stats.get('updated') or 0) < 180
        self.known = inventory.by_address(state_dir)
        try:
            with open(os.path.join(state_dir, 'tls_src.txt')) as handle:
                self.table = handle.read().splitlines()
        except OSError:
            self.table = []

    def name_of(self, address):
        found = self.users.get(address) or ''
        return str(found.get('user') or '') if isinstance(found, dict) else str(found)

    def networks(self):
        """ [(interface, network)], without the internet side and the firewall itself """
        result = []
        for name in self.policy.get('interfaces') or {}:
            if name in ('lo0', 'loopback'):
                continue
            for value in self.resolver.resolve(name) or []:
                network = ipaddress.ip_network(value, strict=False)
                if network.is_private and not network.is_loopback and not network.is_link_local:
                    result.append((name, network))
        return result

    def _policies(self, address, prefixes):
        for item in self.policy['policies']:
            if not item['enabled'] or item['traffic'] != 'outbound' or item['action'] not in ('block', 'reject') or item.get('users'):
                continue
            if item['origin'] in ('enforce', 'threat'):
                continue
            found = [x for x in item['selectors'] if x.startswith(prefixes)]
            if found and _inside(address, self.resolver.resolve(item['network'])):
                yield item, found

    def _security(self, address, interface, field):
        for item in self.policy.get('security', []):
            if item['enabled'] and item[field] and interface in item['interfaces'] and \
                    _inside(address, self.resolver.resolve(item['network'])):
                return item
        return None

    def protection(self, address, interface):
        """ {key: [state, text]}, state: on, part (switched on, does not work) or off """
        address = ipaddress.ip_address(address)
        active = self.policy['enabled']
        result = {}

        def put(key, good, text, wanted=False):
            result[key] = ['on' if good else 'part' if wanted else 'off', text]
        found = any(self._policies(address, ('ads:',))) if active else False
        put('ads', found, 'by DNS' if found else 'switched off')
        count = len({x for _, names in self._policies(address, ('app:', 'category:', 'dpi:', 'dpicat:')) for x in names}) if active else 0
        put('apps', count, '%d blocked' % count if count else 'nothing blocked')
        for key, name, field in (('threat', 'threat', 'outbound_interfaces'), ('dns', 'enforce', 'interfaces')):
            settings = self.policy[name]
            good = active and settings['enabled'] and interface in settings.get(field, [])
            put(key, good, '' if good else 'not for this network' if active and settings['enabled'] else 'switched off')
        decrypted = bool(self.tls.get('active')) and in_table(address, self.table)
        broken = self.failed.get('TLS inspection') if decrypted else None
        decrypted = decrypted and not broken
        put('decrypt', decrypted, '' if decrypted else broken or '; '.join(self.tls.get('problems') or []) or (
            'not for this device' if self.tls.get('active') else 'switched off'), bool(broken or self.tls.get('problems')))
        wanted = str(self.html.get('enabled')) == '1'
        rules = self.stats.get('hide_rules', 0) + self.stats.get('block_rules', 0)
        chosen = self._chosen(address, 'clients', True) and not self._chosen(address, 'clients_exempt', False)
        good = wanted and decrypted and chosen and self.html_runs and rules > 0
        answers = str(self.html.get('answers')) == '1' and self._chosen(address, 'answer_clients', True)
        put('html', good, ('answers cookie questions' if answers else '') if good else 'switched off' if not wanted else 'needs decryption' if not decrypted else
            'not chosen on the page HTML filter' if not chosen else 'the service does not run' if not self.html_runs else 'no rules loaded', wanted and decrypted and chosen)
        scan = bool(self.tls.get('malware_scan'))
        broken = self.failed.get('Malware scan')
        put('malware', scan and decrypted and not broken, 'needs decryption' if scan and not decrypted else 'switched off' if not scan else
            broken or '', scan and decrypted)
        put('attacks', *self._attacks(address, interface, decrypted, active))
        item = self._security(address, interface, 'safesearch') if active else None
        good = item is not None and item['safesearch'] != 'off' and not item['users']
        put('search', good, item['safesearch'] if good else 'switched off')
        return result

    def _chosen(self, address, field, default):
        """ lists of addresses on the page HTML filter, default: what an empty one means """
        networks = [x.strip() for x in str(self.html.get(field) or '').split(',') if x.strip()]
        return _inside(address, networks) if networks else default

    def _attacks(self, address, interface, decrypted, active):
        """ (good, text, wanted) """
        item = self._security(address, interface, 'ips') if active else None
        if item is None:
            return False, 'no security policy with a profile', False
        text = '%s, %s' % (item['ips'], 'blocks' if item['ips_mode'] == 'protect' else 'only reports')
        if item['users']:
            text += ', for some users'
        ids = self.policy.get('ids', {})
        places = []
        if ids.get('enabled') and interface in ids.get('interfaces', []) and interface not in TUNNELS:
            if not {'Intrusion prevention'} & set(self.failed):
                places.append('network')
        if str(self.html.get('ips')) == '1' and decrypted and self.inspection.get('rules') and self.html_runs and \
                'Intrusion prevention in decrypted traffic' not in self.failed:
            places.append('decrypted traffic')
        if places:
            return True, '%s (%s)' % (text, ' and '.join(places)), True
        broken = [self.failed[x] for x in ('Intrusion prevention in decrypted traffic', 'Intrusion prevention') if x in self.failed]
        if broken:
            return False, broken[0], True
        if interface in TUNNELS:
            return False, 'in a tunnel only in decrypted traffic: page TLS inspection', True
        return False, 'Suricata does not inspect this interface', True

    def checks(self):
        """ what the watchdog checked, with what happens to the traffic when it fails """
        allowed = self.tls.get('fail_open') or []
        effect = {
            'TLS inspection': 'proxy' in allowed, 'Malware scan': 'malware' in allowed, 'HTML filter': 'urls' in allowed,
            'Intrusion prevention in decrypted traffic': 'attacks' in allowed, 'Deep packet inspection': True, 'Data loss prevention': 'data' in allowed,
        }
        return [{'name': k, 'failed': bool(v.get('failed')), 'detail': v.get('detail', ''), 'since': v.get('since'),
                 'passes': effect.get(k)} for k, v in (self.health.get('checks') or {}).items()]

    def build(self):
        networks = self.networks()
        rows = []
        for name, network in networks:
            sample = next(iter(network.hosts()), network.network_address) if network.num_addresses > 2 else network.network_address
            rows.append({'interface': name, 'network': str(network), 'protection': self.protection(sample, name)})
        settings = self.policy['devices']
        waiting = inventory.waiting(settings, self.state_dir)
        devices = []
        # everything in the network, not only what the filter service has seen
        clients = {k: {'last': v['last']} for k, v in self.known.items() if self.now - v['last'] < 86400 and v['addresses'][0] == k}
        for text, seen in dict(clients, **(self.stats.get('clients') or {})).items():
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            fits = [x for x in networks if x[1].version == address.version and address in x[1]]
            interface = max(fits, key=lambda x: x[1].prefixlen)[0] if fits else ''
            devices.append(dict({k: seen.get(k, 0) for k in ('pages', 'blocked', 'denied', 'requests', 'last')}, address=text,
                                name=self.known.get(text, {}).get('name', ''), maker=self.known.get(text, {}).get('maker', ''),
                                mac=self.known.get(text, {}).get('mac', ''),
                                approved=self.known[text]['mac'] in settings['approved'] if text in self.known else None,
                                waiting=text in waiting,
                                user=self.name_of(text), interface=interface, protection=self.protection(address, interface)))
        devices.sort(key=lambda x: (not x['waiting'], -x['last']))
        return {'enabled': self.policy['enabled'], 'keys': KEYS, 'networks': rows, 'devices': devices[:200],
                'approval': {'mode': settings['approval'], 'approved': len(settings['approved']), 'interfaces': settings['approval_interfaces'],
                             'waiting': len({x['mac'] for x in waiting.values()}), 'known': len({x['mac'] for x in self.known.values()})},
                'checks': self.checks(), 'checked': self.health.get('updated'), 'bypassed': bool(self.health.get('bypassed')),
                'since': self.stats.get('started') if self.html_runs else None}
