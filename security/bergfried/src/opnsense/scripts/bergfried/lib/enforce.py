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

    DNS enforcement: clients of the selected interfaces can only resolve
    names through this firewall, so DNS policies, ad blocking and the
    statistics apply to all of them.

    - plain DNS (53) to other servers is redirected to Unbound (or, to drop
      HTTPS records against ECH, to the dnsdist listener of
      os-bergfried-dnsdist, which forwards to Unbound)
    - DNS over TLS/QUIC (853) to other servers is blocked
    - DNS over HTTPS: known servers are blocked by address (pf), by name
      (DNS) and by server name (TLS/QUIC layer), lists of os-bergfried-webfilter
    - QUIC (UDP 443) can be blocked, so browsers fall back to TCP
    - canary domains switch off DoH in Firefox and iCloud Private Relay

    The names are handled as a virtual policy (origin "enforce"), so the
    regular DNS and TLS/QUIC backends do the work. The port rules are
    registered by bergfried_firewall() from enforce.json.
"""
import json
import os

VIRTUAL_UUID = 'bergfried-enforce'
# Firefox (DoH), Apple iCloud Private Relay: NXDOMAIN asks the client to use the local resolver
CANARY_DOMAINS = ['use-application-dns.net', 'mask.icloud.com', 'mask-h2.icloud.com']
STRIP_PORT = 5357      # dnsdist listener of os-bergfried-dnsdist without HTTPS records
DNSDIST_PLUGIN = '/usr/local/etc/inc/plugins.inc.d/bergfried_dnsdist.inc'


def virtual_policy(enforce):
    if not enforce['enabled'] or not enforce['interfaces']:
        return None
    selectors = []
    if enforce['block_doh'] != 'none':
        selectors.append('bypass:%s' % enforce['block_doh'])
    if enforce['canary']:
        selectors.append('enforce:canary')
    if not selectors:
        return None
    return {
        'uuid': VIRTUAL_UUID,
        'enabled': True,
        'sequence': 1,
        # reject: NXDOMAIN, clients give up at once instead of trying the returned address
        'action': 'reject',
        'traffic': 'outbound',
        'interfaces': list(enforce['interfaces']),
        'ipprotocol': 'inet46',
        'network': 'any',
        'selectors': selectors,
        'log': True,
        'description': 'DNS enforcement',
        'origin': 'enforce',
        'schedule': '',
        'users': [],
    }


def _write_atomic(filename, content):
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
    os.replace(tmp, filename)


def _read(filename):
    try:
        with open(filename) as handle:
            return handle.read()
    except OSError:
        return None


def compile_enforce(policy, resolver, providers, state_dir):
    """
    :return: (status dict, changed)
    """
    enforce = policy['enforce']
    active = bool(policy['enabled'] and enforce['enabled'] and enforce['interfaces'])
    warnings = []
    exclude = []
    doh_ips = []
    if active:
        for value in enforce['exclude']:
            resolved = resolver.resolve(value)
            if resolved is None:
                warnings.append('exception "%s" can not be translated' % value)
            else:
                exclude.extend(resolved)
        if enforce['block_doh'] != 'none':
            provider = providers.get('bypass')
            if provider is None:
                warnings.append('blocking DNS over HTTPS needs os-bergfried-webfilter')
            else:
                doh_ips, ip_warnings = provider.networks('doh')
                warnings.extend(ip_warnings)
    target_port = 53
    if active and enforce['strip_https']:
        if not enforce['redirect_dns']:
            warnings.append('dropping HTTPS records (ECH) needs "Redirect DNS"')
        elif os.path.exists(DNSDIST_PLUGIN):
            # the firewall falls back to port 53 while dnsdist is not running
            target_port = STRIP_PORT
        else:
            warnings.append('dropping HTTPS records (ECH) needs os-bergfried-dnsdist from the Bergfried repository')
    if active and 'wan' in enforce['interfaces']:
        warnings.append('WAN selected: DNS enforcement acts on the interfaces the clients come from '
                        '(LAN, OpenVPN, WireGuard …), not on WAN')
    if active and not enforce['redirect_dns'] and enforce['block_doh'] != 'none':
        warnings.append('without redirecting DNS clients can still use other plain DNS servers')

    exclude_file = os.path.join(state_dir, 'enforce_exclude.txt')
    doh_file = os.path.join(state_dir, 'enforce_doh.txt')
    rules = {
        'active': active,
        'interfaces': enforce['interfaces'] if active else [],
        'exclude_table': 'bergfried_enf_excl',
        'exclude_file': exclude_file,
        'doh_table': 'bergfried_enf_doh',
        'doh_file': doh_file,
        'doh_ips': len(doh_ips),
        'redirect_dns': enforce['redirect_dns'],
        'redirect_port': target_port,
        'redirect_self': target_port != 53,
        'block_dot': enforce['block_dot'],
        'block_quic': enforce['block_quic'],
    }
    changed = False
    for filename, content in ((exclude_file, ''.join('%s\n' % x for x in sorted(set(exclude)))),
                              (doh_file, ''.join('%s\n' % x for x in doh_ips)),
                              (os.path.join(state_dir, 'enforce.json'), json.dumps(rules, indent=2))):
        old = _read(filename)
        if old != content:
            _write_atomic(filename, content)
            # a first, inactive configuration changes nothing in pf
            changed = changed or active or old is not None
    status = {
        'active': active,
        'warnings': warnings,
        'doh_ips': len(doh_ips),
        'exclude': len(set(exclude)),
        'redirect_port': target_port,
    }
    return status, changed
