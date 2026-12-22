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

    Bergfried provider "app": applications and services (app:youtube, ...).

    The domain lists ship with the package and are generated from
    v2fly/domain-list-community (MIT) by tools/gen_apps.py, without shared
    infrastructure such as AWS or CDN domains. Enforced by the DNS layer and
    the TLS/QUIC layer (Suricata). Applications that connect to fixed
    addresses without DNS (Telegram) have an official list of their networks
    in apps/<key>.net, enforced by pf.
"""
import json
import os

from . import BaseProvider, Resolution

PREFIX = 'app'
DATA_DIR = '/usr/local/opnsense/data/bergfried'


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self.data_dir = os.environ.get('BERGFRIED_APP_DATA', DATA_DIR)
        with open(os.path.join(self.data_dir, 'catalog', 'app.json')) as handle:
            self.known = set(json.load(handle)['items'])

    def resolve(self, key):
        if key not in self.known:
            return None
        path = os.path.join(self.data_dir, 'apps', '%s.txt' % key)
        try:
            with open(path) as handle:
                count = sum(1 for line in handle if line.strip())
        except OSError:
            return Resolution(warnings=['application %s: data file missing' % key])
        networks = []
        try:
            with open(os.path.join(self.data_dir, 'apps', '%s.net' % key)) as handle:
                networks = [x.split('#')[0].strip() for x in handle if x.split('#')[0].strip()]
        except OSError:
            pass
        result = Resolution(networks=networks, domain_files=[{
            'path': path,
            'wildcard': False,        # per line: "*.example.com" includes subdomains
            'count': count,
            'name': 'app:%s' % key,
            'version': int(os.path.getmtime(path)),
            'sni': True,              # small enough for the TLS/QUIC layer
        }])
        try:
            # networks shared with other services, only for gateway and bandwidth
            with open(os.path.join(self.data_dir, 'apps', '%s.steer' % key)) as handle:
                result.steer.update(x.strip() for x in handle if x.strip() and not x.startswith('#'))
        except OSError:
            pass
        return result
