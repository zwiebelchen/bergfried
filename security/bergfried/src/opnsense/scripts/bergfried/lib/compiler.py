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

    Resolve every policy through the providers and hand the result to the
    backends: pf enforces networks, the DNS backend domains, the TLS/QUIC
    backend server names. Other Bergfried plugins install additional backends
    into lib/backends (module with EXTRA = True and a Backend class, e.g. the
    deep packet inspection of os-bergfried-dpi). Every backend reports per
    policy what it enforces; the GUI shows the combined status.
"""
import hashlib
import importlib
import ipaddress
import json
import os
import pkgutil
import syslog
import time

from .config import load_policy
from .providers import Resolution, load_providers
from .backends.pf import PfBackend
from .backends.dns import DnsBackend, NetworkResolver
from .backends.sni import SniBackend
from .ips import compile_ips
from .learn import prepare as prepare_learning
from .enforce import compile_enforce
from .safesearch import compile_safesearch
from .schedule import is_active
from .sources import load_sources
from . import backends as backends_pkg



# virtual policies of the core, not in the policy list
BUILTIN_NAMES = {
    'bergfried-enforce': 'DNS enforcement',
    'bergfried-threat-in': 'Threat protection',
    'bergfried-threat-out': 'Threat protection',
}

def load_extra_backends():
    """ backends installed by other plugins: [Backend instance] sorted by name """
    result = {}
    for module_info in pkgutil.iter_modules(backends_pkg.__path__):
        if module_info.name in ('pf', 'dns', 'sni'):
            continue
        try:
            module = importlib.import_module('%s.%s' % (backends_pkg.__name__, module_info.name))
            if getattr(module, 'EXTRA', False) and hasattr(module, 'Backend'):
                backend = module.Backend()
                result[backend.name] = backend
        except Exception as exc:  # a broken backend must not break the others
            syslog.syslog(syslog.LOG_ERR, 'bergfried: unable to load backend %s (%s)' % (module_info.name, exc))
    return [result[x] for x in sorted(result)]


def _write_status(state_dir, status):
    filename = os.path.join(state_dir, 'status.json')
    tmp = filename + '.tmp'
    with open(tmp, 'w') as handle:
        json.dump(status, handle, indent=2)
    os.replace(tmp, filename)


# matches no client: keeps the rules of a user policy in place while nobody is logged on
NOBODY = ['0.0.0.0/32', '::/128']


def make_lookup(state_dir):
    """ function: users and groups of a policy -> (addresses where they are logged on, [warnings]) """
    sources = {}

    def lookup(users):
        if not sources:
            sources.update(load_sources(state_dir) or {'': None})
        addresses = set()
        notes = []
        missing = sorted(set(x.split(':', 1)[0] for x in users) - set(sources))
        if missing:
            notes.append('users and groups need os-bergfried-identity (%s)' % ', '.join(missing))
        by_source = {}
        for entry in users:
            prefix = entry.split(':', 1)[0]
            if prefix in sources:
                by_source.setdefault(id(sources[prefix]), (sources[prefix], []))[1].append(entry)
        for source, entries in by_source.values():
            found, source_notes = source.resolve(entries)
            addresses.update(found)
            notes.extend(source_notes)
        return addresses, notes
    return lookup


def apply_sources(policy, resolutions, warnings, resolver, lookup):
    """
    Policies with users/groups: the local side becomes the addresses of the
    logged on users (inside the local network of the policy). The backends
    get a source table name (pf) or the addresses through the resolver.
    :return: {policy uuid: number of addresses}
    """
    result = {}
    for item in policy['policies']:
        if not item['enabled'] or not item.get('users') or item['uuid'] not in resolutions:
            continue
        addresses, notes = lookup(item['users'])
        if item['network'] not in ('', 'any'):
            local = resolver.resolve(item['network'])
            if local is None:
                notes.append('local network "%s" can not be translated, users not limited to it' % item['network'])
            else:
                nets = [ipaddress.ip_network(x, strict=False) for x in local]
                addresses = set(x for x in addresses if any(
                    ipaddress.ip_network(x, strict=False).version == n.version and
                    ipaddress.ip_network(x, strict=False).subnet_of(n) for n in nets))
        addresses = sorted(addresses, key=lambda x: (':' in x, x))
        table = 'bergfried_u_%s' % hashlib.sha1(item['uuid'].encode()).hexdigest()[:16]
        item['source_table'] = {'table': table, 'addresses': addresses}
        token = '<%s>' % table
        resolver.static[token] = addresses or NOBODY
        item['network'] = token
        if not addresses:
            notes.append('none of these devices is in the network' if all(x.startswith('device:') for x in item['users'])
                         else 'none of these users is logged on')
        warnings[item['uuid']].extend(notes)
        result[item['uuid']] = len(addresses)
    return result


def compile_policy(policy_file, state_dir, update_providers=False, dns_resolver=None):
    os.makedirs(state_dir, exist_ok=True)
    policy = load_policy(policy_file)
    if not policy['enabled']:
        # an empty policy set removes all rules and tables
        policy = dict(policy, policies=[])
    providers = load_providers(policy, state_dir)
    if update_providers:
        for provider in providers.values():
            provider.update()

    resolutions = {}
    warnings = {}
    schedule_state = {}
    outside = {}
    for item in policy['policies']:
        if not item['enabled']:
            continue
        if item.get('schedule'):
            timeranges = policy['schedules'].get(item['schedule'])
            if timeranges is None:
                # like OPNsense: an unknown schedule leaves the rule in place
                schedule_state[item['uuid']] = True
                item.setdefault('_notes', []).append('schedule "%s" does not exist, always enforced' % item['schedule'])
            else:
                schedule_state[item['uuid']] = is_active(timeranges)
                if not schedule_state[item['uuid']]:
                    # outside its times the policy is treated as disabled by every backend
                    outside[item['uuid']] = item['schedule']
                    item['enabled'] = False
                    continue
        resolution = Resolution()
        problems = []
        for selector in item['selectors']:
            prefix, _, key = selector.partition(':')
            provider = providers.get(prefix)
            if provider is None:
                problems.append('%s: provider not installed' % selector)
                continue
            resolved = provider.resolve(key)
            if resolved is None:
                problems.append('%s: unknown selector' % selector)
                continue
            resolution.update(resolved)
        problems.extend(resolution.warnings)
        problems.extend(item.get('_notes', []))
        resolutions[item['uuid']] = resolution
        warnings[item['uuid']] = problems

    resolver = dns_resolver or NetworkResolver(policy.get('interfaces'))
    lookup = make_lookup(state_dir)
    user_status = apply_sources(policy, resolutions, warnings, resolver, lookup)
    backend = PfBackend(state_dir)
    learned, learn_notes = prepare_learning(policy, resolutions, state_dir)
    for uuid, notes in learn_notes.items():
        warnings[uuid].extend(notes)
    pf_status = backend.compile(policy, resolutions, learned)
    dns_status, dns_changed = DnsBackend(state_dir, resolver).compile(policy, resolutions)
    sni_status, sni_changed = SniBackend().compile(policy, resolutions, resolver)
    try:
        ips_status, ips_changed = compile_ips(policy, resolver, state_dir, update_providers, members_of=lookup)
    except Exception as exc:  # must not take the other layers down
        syslog.syslog(syslog.LOG_ERR, 'bergfried: intrusion prevention failed (%s)' % exc)
        ips_status, ips_changed = {x['uuid']: {'rules': 0, 'blocking': 0, 'warnings': ['failed: %s' % exc]}
                                   for x in policy.get('security', []) if x['ips']}, False
    # notes of the parts of a security policy that are no applications
    security_notes = {}
    changed = []
    try:
        found, search_changed = compile_safesearch(policy, resolver, state_dir)
        for uuid, notes in found.items():
            security_notes.setdefault(uuid, []).extend(notes)
        if search_changed:
            changed.append('safesearch')
    except Exception as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: SafeSearch failed (%s)' % exc)
    extra_status = {}
    # addresses of users for the other backends
    policy['members_of'] = lookup
    for extra in load_extra_backends():
        try:
            extra_status[extra.name], extra_changed = extra.compile(policy, resolutions, resolver, state_dir)
        except Exception as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: backend %s failed (%s)' % (extra.name, exc))
            extra_status[extra.name] = {x: {'entries': 0, 'warnings': ['%s layer failed: %s' % (extra.name, exc)]}
                                        for x in resolutions}
            extra_changed = False
        if extra_changed:
            changed.append(extra.name)
        for uuid, notes in getattr(extra, 'security_notes', {}).items():
            security_notes.setdefault(uuid, []).extend(notes)
    if 'url' not in extra_status:
        for item in policy.get('security', []) if policy['enabled'] else []:
            if item['enabled'] and item['urls'].strip():
                security_notes.setdefault(item['uuid'], []).append('URL rules need the HTML filter (os-bergfried-htmlfilter)')

    enforce_status, enforce_changed = compile_enforce(policy, resolver, providers, state_dir)
    if enforce_changed:
        changed.append('enforce')

    per_policy = {}
    for uuid, problems in warnings.items():
        pf_item = pf_status.get(uuid, {'entries': 0, 'warnings': []})
        dns_item = dns_status.get(uuid, {'entries': 0, 'warnings': []})
        sni_item = sni_status.get(uuid, {'entries': 0, 'warnings': []})
        layers = []
        if pf_item['entries'] or uuid in learned:
            layers.append('pf')
        if dns_item['entries']:
            layers.append('dns')
        if sni_item['entries']:
            layers.append('sni')
        notes = list(problems) + dns_item['warnings'] + sni_item['warnings']
        entries = pf_item['entries'] + dns_item['entries']
        for name, backend_status in extra_status.items():
            extra_item = backend_status.get(uuid, {'entries': 0, 'warnings': []})
            if extra_item['entries']:
                layers.append(name)
                entries += extra_item['entries']
            notes += extra_item['warnings']
        if resolutions[uuid].protocols and not any(x in extra_status for x in ('dpi',)):
            notes.append('protocol selectors need deep packet inspection (os-bergfried-dpi)')
        if not layers and not resolutions[uuid].domain_count() and not resolutions[uuid].protocols:
            notes += pf_item['warnings']
        elif not layers:
            notes.append('nothing enforced')
        per_policy[uuid] = {
            'entries': entries,
            'layers': layers,
            'warnings': notes
        }

    for uuid, count in user_status.items():
        if uuid in per_policy:
            per_policy[uuid]['users'] = count
    for uuid, name in outside.items():
        per_policy[uuid] = {'entries': 0, 'layers': [], 'warnings': [], 'inactive': 'outside schedule %s' % name}

    # security policies: result per line (application)
    security = {}
    for item in policy['policies']:
        if item.get('parent'):
            security.setdefault(item['parent'], []).append(dict(
                per_policy.get(item['uuid'], {'entries': 0, 'layers': [], 'warnings': []}),
                entry=item['entry'], uuid=item['uuid']))
    status = {
        'security': security,
        'ips': ips_status,
        'security_notes': security_notes,
        'compiled': time.strftime('%Y-%m-%d %H:%M:%S'),
        'schedule_state': schedule_state,
        'enabled': policy['enabled'],
        # own policies; the built-in ones (DNS enforcement, threat protection) are listed apart
        'active': len([x for x in resolutions if x not in BUILTIN_NAMES]),
        'builtin': sorted(set(BUILTIN_NAMES[x] for x in resolutions if x in BUILTIN_NAMES)),
        'entries': sum(x['entries'] for x in per_policy.values()),
        'providers': sorted(providers),
        'dns_changed': dns_changed,
        'sni_changed': sni_changed or ips_changed,      # both are rule files of Suricata
        'changed': changed,
        'enforce': enforce_status,
        'policies': per_policy
    }
    _write_status(state_dir, status)
    return status, backend
