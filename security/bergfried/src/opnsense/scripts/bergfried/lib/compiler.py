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
import importlib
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
from .enforce import compile_enforce
from .schedule import is_active
from . import backends as backends_pkg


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

    backend = PfBackend(state_dir)
    pf_status = backend.compile(policy, resolutions)
    resolver = dns_resolver or NetworkResolver(policy.get('interfaces'))
    dns_status, dns_changed = DnsBackend(state_dir, resolver).compile(policy, resolutions)
    sni_status, sni_changed = SniBackend().compile(policy, resolutions, resolver)
    extra_status = {}
    changed = []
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

    enforce_status, enforce_changed = compile_enforce(policy, resolver, providers, state_dir)
    if enforce_changed:
        changed.append('enforce')

    per_policy = {}
    for uuid, problems in warnings.items():
        pf_item = pf_status.get(uuid, {'entries': 0, 'warnings': []})
        dns_item = dns_status.get(uuid, {'entries': 0, 'warnings': []})
        sni_item = sni_status.get(uuid, {'entries': 0, 'warnings': []})
        layers = []
        if pf_item['entries']:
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

    for uuid, name in outside.items():
        per_policy[uuid] = {'entries': 0, 'layers': [], 'warnings': [], 'inactive': 'outside schedule %s' % name}

    status = {
        'compiled': time.strftime('%Y-%m-%d %H:%M:%S'),
        'schedule_state': schedule_state,
        'enabled': policy['enabled'],
        'active': len(resolutions),
        'entries': sum(x['entries'] for x in per_policy.values()),
        'providers': sorted(providers),
        'dns_changed': dns_changed,
        'sni_changed': sni_changed,
        'changed': changed,
        'enforce': enforce_status,
        'policies': per_policy
    }
    _write_status(state_dir, status)
    return status, backend
