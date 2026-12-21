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

    Bergfried providers "dpi" (protocols, dpi:bittorrent) and "dpicat"
    (protocol categories, dpicat:vpn) recognised by nDPI, enforced by the
    deep packet inspection backend (lib/backends/dpi.py).
"""
import json
import os

from . import BaseProvider, Resolution

PREFIX = 'dpi'
DATA_DIR = '/usr/local/opnsense/data/bergfried'
# dissectors nDPI only loads in its not-for-profit mode
DUAL_LICENSED = {'tls', 'dtls', 'quic', 'dns', 'dhcp'}
# categories that match almost everything
BROAD = {'web', 'network', 'system', 'cloud'}


def load_catalog(name):
    data_dir = os.environ.get('BERGFRIED_DPI_DATA', DATA_DIR)
    with open(os.path.join(data_dir, 'catalog', '%s.json' % name)) as handle:
        return json.load(handle)['items']


def license_mode(policy):
    settings = (policy.get('extensions') or {}).get('BergfriedDpi') or {}
    return 'full' if settings.get('license') == 'full' else 'lgpl'


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self.known = set(load_catalog('dpi'))

    def resolve(self, key):
        key = key.lower()
        if key not in self.known:
            return None
        warnings = []
        if key in DUAL_LICENSED and license_mode(self.policy) != 'full':
            warnings.append('dpi:%s needs the full nDPI mode (non-commercial use only), '
                            'use the DNS and TLS/QUIC layers instead' % key)
        return Resolution(protocols=[key], warnings=warnings)
