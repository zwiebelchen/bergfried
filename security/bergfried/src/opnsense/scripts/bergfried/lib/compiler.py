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
    backends: pf enforces networks, the DNS backend domains. Every backend
    reports per policy what it enforces; the GUI shows the combined status.
"""
import json
import os
import time

from .config import load_policy
from .providers import Resolution, load_providers
from .backends.pf import PfBackend
from .backends.dns import DnsBackend, NetworkResolver
from .backends.sni import SniBackend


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
    for item in policy['policies']:
        if not item['enabled']:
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
        resolutions[item['uuid']] = resolution
        warnings[item['uuid']] = problems

    backend = PfBackend(state_dir)
    pf_status = backend.compile(policy, resolutions)
    resolver = dns_resolver or NetworkResolver(policy.get('interfaces'))
    dns_status, dns_changed = DnsBackend(state_dir, resolver).compile(policy, resolutions)
    sni_status, sni_changed = SniBackend().compile(policy, resolutions, resolver)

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
        if not layers and not resolutions[uuid].domain_count():
            notes += pf_item['warnings']
        elif not layers:
            notes.append('nothing enforced')
        per_policy[uuid] = {
            'entries': pf_item['entries'] + dns_item['entries'],
            'layers': layers,
            'warnings': notes
        }

    status = {
        'compiled': time.strftime('%Y-%m-%d %H:%M:%S'),
        'enabled': policy['enabled'],
        'active': len(resolutions),
        'entries': sum(x['entries'] for x in per_policy.values()),
        'providers': sorted(providers),
        'dns_changed': dns_changed,
        'sni_changed': sni_changed,
        'policies': per_policy
    }
    _write_status(state_dir, status)
    return status, backend
