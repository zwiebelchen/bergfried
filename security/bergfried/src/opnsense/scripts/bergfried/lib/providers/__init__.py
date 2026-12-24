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

    Selector providers.

    A provider resolves selectors of one prefix ("<prefix>:<key>") into
    networks and domains. Every module in this package exporting PREFIX and
    a Provider class is loaded; other Bergfried plugins install their own
    module here (e.g. providers/country.py from the geoblock plugin).
"""
import importlib
import ipaddress
import os
import pkgutil
import syslog


class Resolution:
    """ what a selector stands for, each backend enforces the parts it understands """

    def __init__(self, networks=None, domains=None, warnings=None, domain_files=None, protocols=None, link_files=None):
        self.networks = set()
        self.domains = set()
        # networks shared with other services: for gateway and bandwidth, never to block
        self.steer = set()
        # protocols and categories recognised by deep packet inspection (nDPI), "bittorrent", "cat:vpn"
        self.protocols = set(x.lower() for x in protocols or [])
        self.warnings = list(warnings or [])
        # large domain lists stay on disk: [{'path': ..., 'wildcard': bool, 'count': int, 'name': str}]
        self.domain_files = list(domain_files or [])
        # single addresses "name/path", for the HTML filter: [{'path': ..., 'count': int, 'name': str, 'version': ...}]
        self.link_files = list(link_files or [])
        for net in networks or []:
            self.add_network(net)
        for domain in domains or []:
            self.add_domain(domain)

    def add_network(self, value):
        try:
            self.networks.add(str(ipaddress.ip_network(value.strip(), strict=False)))
            return True
        except ValueError:
            return False

    def add_domain(self, value):
        value = value.strip().lower().rstrip('.')
        if value:
            self.domains.add(value)

    def update(self, other):
        self.networks.update(other.networks)
        self.steer.update(other.steer)
        self.domains.update(other.domains)
        self.protocols.update(other.protocols)
        self.warnings.extend(x for x in other.warnings if x not in self.warnings)
        for item in other.domain_files:
            if item['path'] not in [x['path'] for x in self.domain_files]:
                self.domain_files.append(item)
        for item in other.link_files:
            if item['path'] not in [x['path'] for x in self.link_files]:
                self.link_files.append(item)

    def domain_count(self):
        return len(self.domains) + sum(int(x.get('count', 0)) for x in self.domain_files)

    def __len__(self):
        return len(self.networks) + self.domain_count() + len(self.protocols) + sum(int(x.get('count', 0)) for x in self.link_files)


class BaseProvider:
    """ provider contract, see docs/ARCHITEKTUR.md """

    def __init__(self, policy, state_dir):
        self.policy = policy
        self.state_dir = state_dir

    def resolve(self, key):
        """
        :param key: selector without prefix
        :return: Resolution or None when unknown
        """
        raise NotImplementedError

    def update(self):
        """ refresh downloaded data and catalog, return True when something changed """
        return False


def load_providers(policy, state_dir):
    providers = {}
    for module_info in pkgutil.iter_modules(__path__):
        try:
            module = importlib.import_module('%s.%s' % (__name__, module_info.name))
            prefix = getattr(module, 'PREFIX', None)
            if prefix and hasattr(module, 'Provider') and prefix not in providers:
                providers[prefix] = module.Provider(policy, state_dir)
        except Exception as exc:  # a broken provider must not break the others
            syslog.syslog(syslog.LOG_ERR, 'bergfried: unable to load provider %s (%s)' % (module_info.name, exc))
    return providers
