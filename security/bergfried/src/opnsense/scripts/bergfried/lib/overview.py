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
from .devicetype import NAMES
from . import memory

HTML_STATS = '/var/db/bergfried-htmlfilter/stats/stats.json'
TUNNELS = ('openvpn', 'wireguard', 'enc0')
MEMBERS = '/var/db/bergfried-htmlfilter/dlp_users.json'
KEYS = ['ads', 'apps', 'threat', 'dns', 'decrypt', 'html', 'malware', 'attacks', 'dlp', 'search']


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
    def __init__(self, policy, resolver, state_dir, users=None, html_stats=HTML_STATS, now=None, members=MEMBERS):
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
        self.members = _json(members)
        extensions = policy.get('extensions', {})
        self.html = extensions.get('BergfriedHtmlFilter') or {}
        self.waf = extensions.get('BergfriedWaf') or {}
        # the service writes its statistics every 30 seconds
        self.html_runs = self.now - float(self.stats.get('updated') or 0) < 180
        self.known = inventory.by_address(state_dir)
        try:
            with open(os.path.join(state_dir, 'tls_src.txt')) as handle:
                self.table = handle.read().splitlines()
        except OSError:
            self.table = []
        try:
            # clients where only browsers are decrypted, os-bergfried-tls
            with open(os.environ.get('BERGFRIED_TLS_BROWSERS', '/usr/local/etc/squid/bergfried_browsers.acl')) as handle:
                self.browsers = handle.read().splitlines()
        except OSError:
            self.browsers = []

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
        """
        {key: [state, text]}, a state never promises more than what really happens:
        on       decided before anything passes
        partial  works, but something passes without a look at it, the text says what
        report   is only reported
        broken   switched on, does not work
        exempt   left out by an exception in the settings
        off
        """
        address = ipaddress.ip_address(address)
        active = self.policy['enabled']
        result = {}
        enforce = self.policy['enforce']
        # without the enforcement a device can ask another DNS server
        dns = bool(active and enforce['enabled'] and interface in enforce.get('interfaces', []))
        others = 'only for devices that use the DNS of the firewall: DNS enforcement is off here'
        found = any(self._policies(address, ('ads:',))) if active else False
        result['ads'] = ['off', 'switched off'] if not found else ['on', 'by DNS'] if dns else ['partial', others]
        result['apps'] = self._applications(address, interface, dns, others) if active else ['off', 'nothing blocked']
        threat = self.policy['threat']
        result['threat'] = ['on', ''] if active and threat['enabled'] and interface in threat.get('outbound_interfaces', []) else \
            ['off', 'not for this network' if active and threat['enabled'] else 'switched off']
        if dns and address in [x for y in enforce.get('exclude') or [] for x in self._addresses(y, address)]:
            result['dns'] = ['exempt', 'exception on the page DNS enforcement']
        elif dns:
            result['dns'] = ['on', ''] if enforce.get('block_doh') not in (None, '', 'none') else ['partial', 'encrypted DNS of browsers is not blocked']
        else:
            result['dns'] = ['off', 'not for this network' if active and enforce['enabled'] else 'switched off']
        tls = self.policy.get('extensions', {}).get('BergfriedTls') or {}
        listed = bool(self.tls.get('active')) and in_table(address, self.table)
        broken = self.failed.get('TLS inspection') if listed else None
        decrypted = listed and not broken
        if decrypted:
            result['decrypt'] = ['on', 'web traffic, without the exceptions on the page'] if str(tls.get('block_quic', '1')) == '1' else \
                ['partial', 'QUIC is not blocked and passes without decryption']
            if in_table(address, self.browsers) and result['decrypt'][0] == 'on':
                result['decrypt'] = ['partial', 'only browsers, apps pass']
        elif broken or self.tls.get('problems'):
            result['decrypt'] = ['broken', broken or '; '.join(self.tls['problems'])]
        elif self.tls.get('active'):
            result['decrypt'] = ['exempt', 'exception on the page TLS inspection'] if self._listed(address, tls.get('exclude_sources')) else ['off', 'not for this device']
        else:
            result['decrypt'] = ['off', 'switched off']
        result['html'] = self._html(address, decrypted)
        scan = bool(self.tls.get('malware_scan'))
        broken = self.failed.get('Malware scan')
        result['malware'] = ['off', 'switched off'] if not scan else ['off', 'needs decryption'] if not decrypted else \
            ['broken', broken] if broken else ['on', 'downloads in decrypted traffic']
        result['attacks'] = self._attacks(address, interface, decrypted, active)
        result['dlp'] = self._data(address, decrypted)
        item = self._security(address, interface, 'safesearch') if active else None
        good = item is not None and item['safesearch'] != 'off' and not item['users']
        result['search'] = ['off', 'switched off'] if not good else ['on', item['safesearch']] if dns else ['partial', '%s, %s' % (item['safesearch'], others)]
        return result

    @staticmethod
    def _addresses(network, address):
        try:
            return [address] if address in ipaddress.ip_network(network, strict=False) else []
        except ValueError:
            return []

    def _listed(self, address, text):
        return any(self._addresses(x.strip(), address) for x in str(text or '').split(',') if x.strip())

    def _applications(self, address, interface, dns, others):
        found = {x for _, names in self._policies(address, ('app:', 'category:', 'dpi:', 'dpicat:')) for x in names}
        if not found:
            return ['off', 'nothing blocked']
        text = '%d blocked' % len(found)
        if any(x.startswith('dpi') for x in found) and 'Deep packet inspection' in self.failed:
            return ['broken', self.failed['Deep packet inspection']]
        ids = self.policy.get('ids', {})
        # by the name in the connection, whatever DNS server the device uses
        names = self.policy.get('sni_layer') and ids.get('enabled') and ids.get('mode') != 'pcap' and interface in ids.get('interfaces', []) \
            and interface not in TUNNELS and 'Intrusion prevention' not in self.failed
        if any(not x.startswith('dpi') for x in found) and not dns and not names:
            return ['partial', '%s, %s' % (text, others)]
        if any(x.startswith('dpi') for x in found):
            return ['partial', '%s, protocols are recognised after the first packets' % text]
        return ['on', text]

    def _html(self, address, decrypted):
        if str(self.html.get('enabled')) != '1':
            return ['off', 'switched off']
        if not decrypted:
            return ['off', 'needs decryption']
        if self._chosen(address, 'clients_exempt', False):
            return ['exempt', 'exception on the page HTML filter']
        if not self._chosen(address, 'clients', True):
            return ['off', 'not chosen on the page HTML filter']
        if not self.html_runs:
            return ['broken', 'the service does not run']
        if not self.stats.get('hide_rules', 0) + self.stats.get('block_rules', 0):
            return ['broken', 'no rules loaded']
        return ['on', 'answers cookie questions' if str(self.html.get('answers')) == '1' and self._chosen(address, 'answer_clients', True) else '']

    def _data(self, address, decrypted):
        """ data loss prevention: the strictest rule for this device """
        rules = self.policy.get('dlp') or []
        if not rules:
            return ['off', 'switched off']
        if not decrypted:
            return ['off', 'needs decryption']
        mine, left_out = [], False
        for rule in rules:
            who = self.members.get(rule['uuid']) or {}
            if (rule['clients'] and not self._listed(address, ','.join(rule['clients']))) or \
                    (rule['users'] and not self._listed(address, ','.join(who.get('users') or []))):
                continue
            if self._listed(address, ','.join(rule['clients_exempt'] + (who.get('users_exempt') or []))):
                left_out = True
                continue
            mine.append(rule)
        if not mine:
            return ['exempt', 'exception in the rules'] if left_out else ['off', 'no rule for this device']
        if not self.html_runs or 'Data loss prevention' in self.failed:
            return ['broken', self.failed.get('Data loss prevention') or 'the service does not run']
        text = '%d rules, uploads to web sites' % len(mine)
        if not any(x['action'] == 'block' for x in mine):
            return ['report', text]
        if 'data' in (self.tls.get('fail_open') or []):
            return ['partial', '%s; what is too large to be checked passes' % text]
        return ['on', text]

    def _chosen(self, address, field, default):
        """ lists of addresses on the page HTML filter, default: what an empty one means """
        chosen = [x.strip() for x in str(self.html.get(field) or '').split(',') if x.strip()]
        # users, groups and devices: where they are at the moment
        networks = [x for x in chosen if not x.startswith(('user:', 'group:', 'device:'))] + \
            ((self.members.get('html:' + field) or {}).get('users') or [])
        return _inside(address, networks) if chosen else default

    def _attacks(self, address, interface, decrypted, active):
        item = self._security(address, interface, 'ips') if active else None
        if item is None:
            return ['off', 'no security policy with a profile']
        text = '%s, %s' % (item['ips'], 'blocks' if item['ips_mode'] == 'protect' else 'only reports')
        if self._listed(address, ','.join(item.get('ips_exclude') or [])):
            return ['exempt', 'exception in the security policy']
        ids = self.policy.get('ids', {})
        places = []
        if ids.get('enabled') and interface in ids.get('interfaces', []) and interface not in TUNNELS:
            if not {'Intrusion prevention'} & set(self.failed):
                places.append('network')
        if str(self.html.get('ips')) == '1' and decrypted and self.inspection.get('rules') and self.html_runs and \
                'Intrusion prevention in decrypted traffic' not in self.failed:
            places.append('decrypted traffic')
        if not places:
            broken = [self.failed[x] for x in ('Intrusion prevention in decrypted traffic', 'Intrusion prevention') if x in self.failed]
            return ['broken', broken[0] if broken else 'in a tunnel only in decrypted traffic: page TLS inspection' if interface in TUNNELS else
                    'Suricata does not inspect this interface']
        text = '%s (%s)' % (text, ' and '.join(places))
        if item['ips_mode'] != 'protect' or (places == ['network'] and ids.get('mode') == 'pcap'):
            return ['report', text if item['ips_mode'] != 'protect' else '%s, but Suricata only watches: choose the IPS mode' % text]
        missing = [x for x in ('only for some users' if item['users'] else '',
                               'not inside of encrypted connections' if 'decrypted traffic' not in places else '',
                               'only web traffic' if 'network' not in places else '') if x]
        return ['partial', '%s: %s' % (text, ', '.join(missing))] if missing else ['on', text]

    def checks(self):
        """ what the watchdog checked, with what happens to the traffic when it fails """
        allowed = self.tls.get('fail_open') or []
        effect = {
            'TLS inspection': 'proxy' in allowed, 'Malware scan': 'malware' in allowed, 'HTML filter': 'urls' in allowed,
            'Intrusion prevention in decrypted traffic': 'attacks' in allowed, 'Deep packet inspection': True, 'Data loss prevention': 'data' in allowed,
            'Web application firewall': str(self.waf.get('fail_open')) == '1',
        }
        return [{'name': k, 'failed': bool(v.get('failed')), 'detail': v.get('detail', ''), 'since': v.get('since'),
                 'passes': effect.get(k)} for k, v in (self.health.get('checks') or {}).items()]

    def refused(self):
        """ servers whose programs did not accept the certificate of the firewall within the last day """
        try:
            with open(os.path.join(self.state_dir, 'tls_refused.json')) as handle:
                hosts = json.load(handle).get('hosts') or []
        except (OSError, ValueError, AttributeError):
            return 0
        return sum(1 for x in hosts if self.now - x['last'] < 86400)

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
                                name=self.known.get(text, {}).get('name', ''), maker=self.known.get(text, {}).get('maker', ''), type=NAMES.get(self.known.get(text, {}).get('type'), ''), why=self.known.get(text, {}).get('why', ''),
                                mac=self.known.get(text, {}).get('mac', ''),
                                approved=self.known[text]['mac'] in settings['approved'] if text in self.known else None,
                                waiting=text in waiting,
                                user=self.name_of(text), interface=interface, protection=self.protection(address, interface)))
        devices.sort(key=lambda x: (not x['waiting'], -x['last']))
        tunnels = bool(networks) and all(x[0] in TUNNELS for x in networks)
        return {'enabled': self.policy['enabled'], 'memory': memory.usage(tunnels), 'keys': KEYS, 'networks': rows, 'devices': devices[:200],
                'approval': {'mode': settings['approval'], 'approved': len(settings['approved']), 'interfaces': settings['approval_interfaces'],
                             'waiting': len({x['mac'] for x in waiting.values()}), 'known': len({x['mac'] for x in self.known.values()})},
                # saved, but still without effect for more than two minutes
                'unapplied': [k for k, v in (self.health.get('settings') or {}).items() if v.get('changed') and self.now - v['changed'] > 120],
                'refused': self.refused() if self.tls.get('active') else 0,
                'checks': self.checks(), 'checked': self.health.get('updated'), 'bypassed': bool(self.health.get('bypassed')),
                'since': self.stats.get('started') if self.html_runs else None}
