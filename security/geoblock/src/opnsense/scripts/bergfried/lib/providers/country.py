"""
    Copyright (c) 2026 zwiebelchen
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

    Bergfried provider "country": countries as policy selectors (country:DE).

    Installed by os-geoblock into the provider directory of os-bergfried.
    The country data itself stays with GeoBlock: it is downloaded by
    geoblockctl.py under its fair-use rules (at most once per 24 hours) and
    only read here, so Bergfried never contacts the data source itself.
"""
import importlib.util
import os

from . import BaseProvider, Resolution

PREFIX = 'country'
GEOBLOCKCTL = '/usr/local/opnsense/scripts/OPNsense/GeoBlock/geoblockctl.py'


def _load_geoblockctl():
    filename = os.environ.get('BERGFRIED_GEOBLOCKCTL', GEOBLOCKCTL)
    spec = importlib.util.spec_from_file_location('geoblockctl', filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self._geoblock = _load_geoblockctl()
        self._data = self._geoblock.CountryData(self._geoblock.Settings().source)

    def resolve(self, key):
        key = key.upper()
        if len(key) != 2 or not key.isalpha():
            return None
        if not self._data.available():
            return Resolution(warnings=[
                'no country data yet, apply Firewall: GeoBlock once to download it'
            ])
        resolution = Resolution()
        for proto in self._geoblock.PROTOS:
            for network in self._data.networks(proto, key):
                resolution.add_network(network)
        if not resolution.networks:
            resolution.warnings.append('%s: no networks in the GeoBlock data' % key)
        return resolution
