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

    Bergfried provider "dpicat": protocol categories of nDPI (dpicat:vpn),
    see providers/dpi.py.
"""
from . import BaseProvider, Resolution
from .dpi import BROAD, load_catalog

PREFIX = 'dpicat'


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self.known = set(load_catalog('dpicat'))

    def resolve(self, key):
        key = key.lower()
        if key not in self.known:
            return None
        warnings = []
        if key in BROAD:
            warnings.append('dpicat:%s matches a large part of all traffic' % key)
        return Resolution(protocols=['cat:%s' % key], warnings=warnings)
