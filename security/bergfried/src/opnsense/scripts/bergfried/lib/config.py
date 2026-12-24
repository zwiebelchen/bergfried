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

    Load the policy rendered by the OPNsense/Bergfried template and normalise
    the config.xml structure (single items are dicts, multiple items lists,
    empty fields are missing).
"""
import json

from .apppolicy import expand
from .schedule import parse_schedules


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _csv(value):
    return [x.strip() for x in (value or '').split(',') if x.strip()]


def _bool(value, default=False):
    if value is None:
        return default
    return str(value).strip() == '1'


def _enforce(raw):
    """ DNS enforcement settings (Bergfried tab "DNS enforcement") """
    block_doh = raw.get('block_doh') or 'doh'
    return {
        'enabled': _bool(raw.get('enabled')),
        'interfaces': _csv(raw.get('interfaces')),
        'exclude': _csv(raw.get('exclude')),
        'redirect_dns': _bool(raw.get('redirect_dns'), True),
        'block_dot': _bool(raw.get('block_dot'), True),
        'block_doh': block_doh if block_doh in ('none', 'doh', 'vpn-proxy') else 'doh',
        'block_quic': _bool(raw.get('block_quic'), False),
        'canary': _bool(raw.get('canary'), True),
        'strip_https': _bool(raw.get('strip_https'), False),
    }


def _threat(raw):
    """ threat protection settings (Bergfried tab "Threat protection") """
    return {
        'enabled': _bool(raw.get('enabled')),
        'inbound_interfaces': _csv(raw.get('inbound_interfaces')),
        'outbound_interfaces': _csv(raw.get('outbound_interfaces')),
        'lists': _csv(raw.get('lists') if raw.get('lists') is not None else 'c2,drop,compromised,malware-ip,malware,hosted,malware-links,phishing-links'),
    }


def _int(value, default, low, high):
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def _quarantine(raw):
    return {
        'enabled': _bool(raw.get('enabled')),
        'interfaces': _csv(raw.get('interfaces')),
        'triggers': _csv(raw.get('triggers') if raw.get('triggers') is not None else 'threat,ips'),
        'minutes': _int(raw.get('minutes'), 60, 1, 10080),
        'exclude': _csv(raw.get('exclude')),
    }


def _devices(raw):
    return {
        'enabled': _bool(raw.get('enabled'), True),
        'report': _bool(raw.get('report'), True),
        'mail': _bool(raw.get('mail'), False),
        'approval': raw.get('approval') if raw.get('approval') in ('internet', 'none') else 'off',
        'approval_interfaces': _csv(raw.get('approval_interfaces')),
        'approved': [x.lower() for x in _csv(raw.get('approved'))],
    }


def _logging(raw):
    return {
        'retention': _int(raw.get('retention'), 30, 1, 365),
        'syslog': _bool(raw.get('syslog'), True),
        'pass': _bool(raw.get('pass'), False),
    }


def _behavior(raw):
    return {
        'enabled': _bool(raw.get('enabled'), True),
        'ignore': [x.lower().lstrip('*.').rstrip('.') for x in _csv(raw.get('ignore'))],
    }


def _mail(raw, server):
    """ reports by mail, the server is the one of Monit """
    return {
        'enabled': _bool(raw.get('enabled')),
        'failures': _bool(raw.get('failures')),
        'recipients': _csv(raw.get('recipients')),
        'sender': raw.get('sender') or '',
        'interval': 'weekly' if raw.get('interval') == 'weekly' else 'daily',
        'language': 'de' if raw.get('language') == 'de' else 'en',
        'server': {
            'hosts': _csv(server.get('mailserver')),
            'port': _int(server.get('port'), 25, 1, 65535),
            'username': server.get('username') or '',
            'password': server.get('password') or '',
            'ssl': _bool(server.get('ssl')),
            'verify': _bool(server.get('sslverify'), True),
        },
    }


def steering(item):
    """ pf options of a pass policy that chooses the gateway or limits the bandwidth, {} for others """
    if item['action'] != 'pass' or item['traffic'] != 'outbound':
        return {}
    result = {}
    if item.get('gateway'):
        result['gateway'] = item['gateway']
    if item.get('shaper_up') or item.get('shaper_down'):
        # pf wants the direction of the rule first, clients enter the firewall: upload
        result['shaper1'] = item.get('shaper_up') or item['shaper_down']
        result['shaper2'] = item.get('shaper_down') or item['shaper_up']
    return result


def load_policy(filename):
    """
    :param filename: rendered policy.json
    :return: dict with keys enabled, log_default, objects (by uuid), policies (sorted)
    """
    try:
        with open(filename) as handle:
            raw = json.load(handle) or {}
    except FileNotFoundError:
        raw = {}
    everything = raw
    interfaces = {}
    ids = {}
    extensions = {}
    schedules = []
    pipes = {}
    mailserver = {}
    hostname = ''
    if 'bergfried' in raw or 'interfaces' in raw:
        schedules = raw.get('schedules') or []
        interfaces = raw.get('interfaces') or {}
        ids = raw.get('ids') or {}
        extensions = raw.get('extensions') or {}
        mailserver = raw.get('mailserver') or {}
        hostname = raw.get('hostname') or ''
        pipes = {x.get('description'): x['@uuid'] for x in _as_list(raw.get('pipes'))
                 if isinstance(x, dict) and x.get('@uuid') and _bool(x.get('enabled'), True)}
        raw = raw.get('bergfried') or {}
    general = raw.get('general') or {}
    # groups of the central management: which of the limited policies are for this firewall?
    groups = set(_csv(everything.get('firewall_groups')))

    def ours(item):
        wanted = _csv(item.get('firewalls'))
        return _bool(item.get('enabled'), True) and (not wanted or bool(groups & set(wanted)))
    result = {
        'enabled': _bool(general.get('enabled')),
        'log_default': _bool(general.get('log_default'), True),
        'protect_local': _bool(general.get('protect_local'), True),
        'dns_forwarders': _csv(general.get('dns_forwarders')),
        'allowlist': [x.lower() for x in _csv(general.get('allowlist'))],
        'allow_addresses': _csv(general.get('allow_addresses')),
        'interfaces': interfaces,
        # settings of other Bergfried plugins (config.xml OPNsense/Bergfried*), raw
        'extensions': extensions if isinstance(extensions, dict) else {},
        'sni_layer': _bool(general.get('sni_layer'), False),
        'sni_max_names': _int(general.get('sni_max_names'), 1500000, 10000, 20000000),
        'ids': {
            'enabled': _bool(ids.get('enabled')),
            'mode': ids.get('mode') or 'pcap',
            'interfaces': _csv(ids.get('interfaces')),
        },
        'enforce': _enforce(raw.get('enforce') or {}),
        'threat': _threat(raw.get('threat') or {}),
        'quarantine': _quarantine(raw.get('quarantine') or {}),
        'logging': _logging(raw.get('logging') or {}),
        'behavior': _behavior(raw.get('behavior') or {}),
        'incidents': {'enabled': _bool((raw.get('incidents') or {}).get('enabled'), True), 'mail': _bool((raw.get('incidents') or {}).get('mail'), True)},
        'devices': _devices(raw.get('devices') or {}),
        'mail': _mail(raw.get('mail') or {}, mailserver),
        'hostname': hostname,
        'schedules': parse_schedules(schedules),
        'objects': {},
        'policies': []
    }
    for obj in _as_list((raw.get('objects') or {}).get('object')):
        if not isinstance(obj, dict) or not obj.get('@uuid'):
            continue
        result['objects'][obj['@uuid']] = {
            'uuid': obj['@uuid'],
            'enabled': _bool(obj.get('enabled'), True),
            'name': obj.get('name') or '',
            'category': obj.get('category') or '',
            'networks': _csv(obj.get('networks')),
            'domains': _csv(obj.get('domains')),
        }
    for policy in _as_list((raw.get('policies') or {}).get('policy')):
        if not isinstance(policy, dict) or not policy.get('@uuid'):
            continue
        try:
            sequence = int(policy.get('sequence') or 100)
        except ValueError:
            sequence = 100
        result['policies'].append({
            'uuid': policy['@uuid'],
            'enabled': ours(policy),
            'sequence': sequence,
            'action': policy.get('action') or 'block',
            'traffic': policy.get('traffic') or 'outbound',
            'interfaces': _csv(policy.get('interfaces')),
            'ipprotocol': policy.get('ipprotocol') or 'inet46',
            'network': policy.get('network') or 'any',
            'selectors': _csv(policy.get('selectors')),
            'log': _bool(policy.get('log'), True),
            'description': policy.get('description') or '',
            'origin': policy.get('origin') or '',
            'schedule': policy.get('schedule') or '',
            'users': _csv(policy.get('users')),
            # steering of pass policies: gateway (group), traffic shaper per direction
            'gateway': policy.get('gateway') or '',
            'shaper_up': policy.get('shaper_up') or '',
            'shaper_down': policy.get('shaper_down') or '',
        })
    result['security'] = []
    for policy in _as_list((raw.get('security') or {}).get('policy')):
        if not isinstance(policy, dict) or not policy.get('@uuid'):
            continue
        result['security'].append({
            'uuid': policy['@uuid'],
            'enabled': ours(policy),
            'sequence': _int(policy.get('sequence'), 50, 1, 99999),
            'name': policy.get('name') or '',
            'interfaces': _csv(policy.get('interfaces')),
            'network': policy.get('network') or 'any',
            'users': _csv(policy.get('users')),
            'schedule': policy.get('schedule') or '',
            'log': _bool(policy.get('log'), True),
            'entries': policy.get('entries') or '',
            'safesearch': policy.get('safesearch') or '',
            'urls': policy.get('urls') or '',
            'ips': policy.get('ips') or '',
            'ips_mode': policy.get('ips_mode') or 'protect',
            'ips_exclude': _csv(policy.get('ips_exclude')),
            'ips_off': [int(x) for x in _csv(policy.get('ips_off')) if x.isdigit()],
        })
    result['security'].sort(key=lambda x: (x['sequence'], x['uuid']))
    # data loss prevention (os-bergfried-htmlfilter): for whom the rules are, the rest is not known here
    dlp = result['extensions'].get('BergfriedDlp') or {}
    result['dlp'] = [{'uuid': x['@uuid'], 'name': x.get('name') or '', 'users': _csv(x.get('users')), 'users_exempt': _csv(x.get('users_exempt')),
                      'action': x.get('action') or 'report', 'clients': _csv(x.get('clients')), 'clients_exempt': _csv(x.get('clients_exempt'))}
                     for x in _as_list((dlp.get('rules') or {}).get('rule')) if isinstance(x, dict) and x.get('@uuid') and _bool(x.get('enabled'), True)
                     ] if _bool(dlp.get('enabled')) else []
    # everything outside of the policies that follows users and devices, written to one file by the backend "dlp"
    html = result['extensions'].get('BergfriedHtmlFilter') or {}
    result['followed'] = result['dlp'] + [
        {'uuid': 'html:%s' % key, 'users': [x for x in _csv(html.get(key)) if x.startswith(('user:', 'group:', 'device:'))], 'users_exempt': []}
        for key in ('clients', 'clients_exempt', 'answer_clients', 'channel_clients', 'age_clients')
        if _bool(html.get('enabled')) and (key != 'age_clients' or _bool(html.get('age_answers')) and _bool(html.get('age_ack')))]
    cloud = result['extensions'].get('BergfriedCloud') or {}
    result['followed'] += [
        {'uuid': 'cloud:%s' % x['@uuid'], 'users': [y for y in _csv(x.get('users')) if y.startswith(('user:', 'group:', 'device:'))], 'users_exempt': []}
        for x in _as_list((cloud.get('rules') or {}).get('rule')) if isinstance(x, dict) and x.get('@uuid') and _bool(x.get('enabled'), True) and _bool(cloud.get('enabled'))]
    dpi = _bool((result['extensions'].get('BergfriedDpi') or {}).get('enabled'))
    result['policies'].extend(expand(result['security'], result['objects'], pipes, dpi))
    from .enforce import virtual_policy
    from .threat import virtual_policies
    from . import apptime, quota
    wanted = quota.settings(result)
    result['policies'].extend(apptime.virtual_policies(wanted['times'] if wanted['enabled'] else []))
    virtual = virtual_policy(result['enforce'])
    if virtual is not None:
        result['policies'].append(virtual)
    result['policies'].extend(virtual_policies(
        result['threat'], str((result['extensions'].get('BergfriedMisp') or {}).get('enabled')) == '1'))
    # stable order: sequence, then uuid
    result['policies'].sort(key=lambda x: (x.get('order', x['sequence']), x['uuid']))
    return result
