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

    DNS backend: hands domain policies to the DNS blocklist (DNSBL) of
    Unbound on OPNsense. The DNSBL loads every handler module in
    /usr/local/opnsense/scripts/unbound/blocklists, Bergfried ships one
    (bergfried_bl.py) that reads the file written here. Unbound itself and
    its DNSBL stay untouched.

    Semantics follow the DNSBL:
      - only outbound policies are relevant (clients resolving names)
      - block and reject policies become DNSBL policies (reject = NXDOMAIN)
      - pass policies and the global allowlist become exceptions of all
        Bergfried DNS policies
      - per domain the DNSBL picks the policy with the smallest matching
        source network (not the Bergfried sequence)
"""
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import uuid

from ..learn import names_of

PFCTL = '/sbin/pfctl'
IFCONFIG = '/sbin/ifconfig'
MAX_EXCEPTIONS = 2000       # names of a pass policy, every blocked query is compared with them


def _write_atomic(filename, content):
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
    os.replace(tmp, filename)


def policy_id(name):
    """
    Unbound writes this into its statistics, in a column that only takes UUIDs: with anything else the logger of
    OPNsense ends with the first blocked name. Our own policies have names like bergfried-threat-names.
    """
    return str(uuid.uuid5(uuid.NAMESPACE_URL, 'bergfried:%s' % name))


def _pattern(domain):
    """ allowlist entry to an anchored regex as used by the DNSBL passlist """
    if domain.startswith('*.'):
        return r'(.*\.)?%s$' % re.escape(domain[2:])
    return r'^%s$' % re.escape(domain)


LOCALHOST = ['127.0.0.1/32', '::1/128']


def _covers(outer, inner):
    """ does every client of "inner" belong to "outer"? [] is any """
    if not outer:
        return True
    if not inner:
        return False
    nets = [ipaddress.ip_network(x, strict=False) for x in outer]
    return all(any(i.version == n.version and i.subnet_of(n) for n in nets)
               for i in (ipaddress.ip_network(x, strict=False) for x in inner))


class NetworkResolver:
    """ translate the "local network" of a policy into networks for source_nets """

    def __init__(self, interfaces, pfctl=PFCTL, ifconfig=IFCONFIG):
        self.static = {}
        self.interfaces = interfaces or {}
        self.pfctl = pfctl
        self.ifconfig = ifconfig

    def _ifconfig(self, *args):
        try:
            return subprocess.run([self.ifconfig] + list(args), capture_output=True, text=True).stdout
        except OSError:
            return ''

    def _interface(self, name):
        """ interface addresses as ipaddress.ip_interface objects """
        intf = self.interfaces.get(name)
        if intf is None:
            return None
        result = []
        for network in intf.get('networks') or []:
            # OpenVPN and WireGuard: from the configuration, also while the tunnel is down
            try:
                result.append(ipaddress.ip_interface(network))
            except ValueError:
                continue
        if result:
            return result
        dynamic = []
        for family, addr, bits in (('inet', intf.get('ipaddr'), intf.get('subnet')), ('inet6', intf.get('ipaddrv6'), intf.get('subnetv6'))):
            try:
                result.append(ipaddress.ip_interface('%s/%s' % (addr, bits)))
            except ValueError:
                if addr:
                    # dhcp, track6, ...: a fixed IPv4 address and a prefix of the provider is the usual case
                    dynamic.append(family)
        if not result:
            dynamic = ['inet', 'inet6']
        if dynamic and intf.get('if'):
            # dynamic address or a group (OpenVPN, WireGuard, IPsec): ask the running system
            output = self._ifconfig(intf['if'])
            if not output:
                output = ''.join(self._ifconfig(x) for x in self._ifconfig('-g', intf['if']).split())
            for match in re.finditer(r'inet (\S+)(?: --> \S+)? netmask (0x[0-9a-f]+)', output if 'inet' in dynamic else ''):
                bits = bin(int(match.group(2), 16)).count('1')
                result.append(ipaddress.ip_interface('%s/%d' % (match.group(1), bits)))
            for match in re.finditer(r'inet6 (\S+)(?: --> \S+)? prefixlen (\d+)', output if 'inet6' in dynamic else ''):
                if not match.group(1).startswith('fe80'):
                    result.append(ipaddress.ip_interface('%s/%s' % (match.group(1).split('%')[0], match.group(2))))
        return result

    def _alias(self, name):
        """ firewall aliases are pf tables of the same name """
        try:
            sp = subprocess.run([self.pfctl, '-t', name, '-T', 'show'], capture_output=True, text=True)
        except OSError:
            return None
        if sp.returncode != 0:
            return None
        result = []
        for line in sp.stdout.split('\n'):
            line = line.strip()
            if line and not line.startswith('!'):
                try:
                    result.append(str(ipaddress.ip_network(line, strict=False)))
                except ValueError:
                    continue
        return result

    def resolve(self, value):
        """
        :return: list of networks, [] for any, None when unknown
        """
        if value in ('', 'any'):
            return []
        if value in self.static:
            # source tables of user policies (compiler), never "any"
            return list(self.static[value])
        try:
            return [str(ipaddress.ip_network(value, strict=False))]
        except ValueError:
            pass
        if value in self.interfaces:
            addrs = self._interface(value)
            return [str(x.network) for x in addrs] if addrs else None
        if value.endswith('ip') and value[:-2] in self.interfaces:
            addrs = self._interface(value[:-2])
            return [str(ipaddress.ip_network(x.ip)) for x in addrs] if addrs else None
        return self._alias(value)


class DnsBackend:
    name = 'dns'

    def __init__(self, state_dir, resolver=None):
        self.state_dir = state_dir
        self.output = os.path.join(state_dir, 'dns_policies.json')
        self.resolver = resolver

    @staticmethod
    def _drop_needless(dns_policies):
        """
        Unbound does not cache names that are part of a DNSBL policy. An
        exception is only written when a later policy blocks some of its names.
        """
        exact, wild = set(), set()
        for item in dns_policies:
            if item.get('pass'):
                continue
            exact.update(item['domains'])
            for listfile in item['domain_files']:
                try:
                    with open(listfile['path']) as handle:
                        exact.update(x.strip().lower() if not listfile.get('wildcard') or x.startswith('*.')
                                     else '*.' + x.strip().lower() for x in handle if x.strip())
                except OSError:
                    continue
        wild = set(x[2:] for x in exact if x.startswith('*.'))
        plain = set(x.lstrip('*.') for x in exact) if any(x.get('pass') for x in dns_policies) else set()
        parents = set()
        for name in plain:
            labels = name.split('.')
            parents.update('.'.join(labels[i:]) for i in range(1, len(labels)))

        def blocked(name):
            bare = name[2:] if name.startswith('*.') else name
            labels = bare.split('.')
            return bare in plain or any('.'.join(labels[i:]) in wild for i in range(len(labels))) or \
                (name.startswith('*.') and bare in parents)
        result = []
        for item in dns_policies:
            if item.get('pass'):
                names = [x for x in item['domains'] if blocked(x)]
                if not names:
                    continue
                item = dict(item, domains=names, passlist='|'.join(sorted(_pattern(x) for x in names)))
            result.append(item)
        return result

    @staticmethod
    def _scoped_pass(item, resolution, resolver, allowed, dns_policies, warnings):
        """
        Exception for the clients of one policy. The DNSBL asks the policy
        with the smallest network first; one that lists the names and passes
        all of them ends the search for these clients.
        """
        names, note = names_of(resolution, MAX_EXCEPTIONS)
        if note:
            warnings.append('DNS: %s' % note.replace('addresses are not learned', 'too many for DNS exceptions'))
        if not names:
            return 0
        networks = resolver.resolve(item['network'])
        if networks is None:
            warnings.append('local network "%s" can not be translated for DNS' % item['network'])
            return 0
        patterns = sorted(_pattern(x) for x in names)
        allowed.append((networks, patterns))
        if networks:
            dns_policies.append({
                'id': policy_id(item['uuid']),
                'uuid': item['uuid'],
                'pass': True,
                'description': 'Bergfried: %s' % item['description'],
                # the firewall itself looks the names up to learn addresses (lib/learn.py)
                'source_nets': networks + LOCALHOST,
                'rcode': 'NOERROR',
                'address': '0.0.0.0',
                'domains': names,
                'domain_files': [],
                'passlist': '|'.join(patterns),
            })
        return len(names)

    def compile(self, policy, resolutions):
        """
        :return: ({policy uuid: {'entries': int, 'warnings': []}}, changed)
        """
        resolver = self.resolver or NetworkResolver(policy.get('interfaces'))
        forwarders = []
        for item in policy.get('dns_forwarders', []):
            try:
                forwarders.append(ipaddress.ip_address(item))
            except ValueError:
                continue

        status = {}
        passlist = set(_pattern(x) for x in policy.get('allowlist', []))
        dns_policies = []
        allowed = []        # scoped pass policies so far: (networks, patterns)
        for item in policy['policies']:
            if not item['enabled'] or item['uuid'] not in resolutions:
                continue
            resolution = resolutions[item['uuid']]
            count = resolution.domain_count()
            if count == 0:
                continue
            warnings = []
            if item['traffic'] != 'outbound':
                warnings.append('domains are only enforced by DNS for outbound policies')
                status[item['uuid']] = {'entries': 0, 'warnings': warnings}
                continue
            if item['action'] == 'pass' and item.get('scoped'):
                count = self._scoped_pass(item, resolution, resolver, allowed, dns_policies, warnings)
                status[item['uuid']] = {'entries': count, 'warnings': warnings}
                continue
            if item['action'] == 'pass':
                # exceptions for all Bergfried DNS policies
                passlist.update(_pattern(x) for x in resolution.domains)
                names, note = names_of(resolution, MAX_EXCEPTIONS)
                if note:
                    warnings.append('DNS: %s' % note.replace('addresses are not learned', 'too many for DNS exceptions'))
                passlist.update(_pattern(x) for x in names)
                status[item['uuid']] = {'entries': len(names) or len(resolution.domains), 'warnings': warnings}
                continue
            networks = resolver.resolve(item['network'])
            if networks is None:
                warnings.append('local network "%s" can not be translated for DNS, domains not enforced by DNS'
                                % item['network'])
                status[item['uuid']] = {'entries': 0, 'warnings': warnings}
                continue
            if networks and forwarders:
                behind = [str(f) for f in forwarders
                          if not any(f in ipaddress.ip_network(n, strict=False) for n in networks)]
                if behind:
                    warnings.append('clients behind DNS forwarder %s are not covered by this DNS policy'
                                    % ', '.join(behind))
            dns_policies.append({
                'id': policy_id(item['uuid']),
                'uuid': item['uuid'],
                'description': 'Bergfried: %s' % (item['description'] or 'policy %d' % item['sequence']),
                'source_nets': networks,
                'rcode': 'NXDOMAIN' if item['action'] == 'reject' else 'NOERROR',
                'address': '0.0.0.0',
                'domains': sorted(resolution.domains),
                'domain_files': resolution.domain_files,
            })
            # exceptions of earlier policies that hold for all clients of this one
            own = sorted(set(x for nets, patterns in allowed if _covers(nets, networks) for x in patterns))
            if own:
                dns_policies[-1]['passlist'] = '|'.join(own)
            status[item['uuid']] = {'entries': count, 'warnings': warnings}

        dns_policies = self._drop_needless(dns_policies)
        result = {'passlist': '|'.join(sorted(passlist)), 'policies': dns_policies}
        content = json.dumps(result, indent=1, sort_keys=True)
        previous = None
        if os.path.isfile(self.output):
            with open(self.output) as handle:
                previous = hashlib.sha256(handle.read().encode()).hexdigest()
        changed = previous != hashlib.sha256(content.encode()).hexdigest()
        if changed:
            _write_atomic(self.output, content)
        return status, changed
