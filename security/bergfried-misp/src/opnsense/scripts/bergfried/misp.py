#!/usr/local/bin/python3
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

    MISP page of Bergfried:
        misp.py test    query the server now, whatever the interval says
        misp.py status  last result
    The regular query runs with "bergfried.py update" (lib/providers/misp.py).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import POLICY_FILE, STATE_DIR  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.providers.misp import Provider  # noqa: E402


def main(argv):
    policy = load_policy(POLICY_FILE)
    provider = Provider(policy, STATE_DIR)
    if len(argv) > 1 and argv[1] == 'test':
        provider.refresh(force=True)
    meta = provider.meta()
    try:
        with open(os.path.join(provider.base, 'sightings.json')) as handle:
            sightings = json.load(handle)
    except (OSError, ValueError):
        sightings = {}
    print(json.dumps({
        'enabled': provider.settings['enabled'],
        'error': meta.get('error') or '',
        'last_success': meta.get('last_success') or 0,
        'counts': meta.get('counts') or {},
        'sightings': {k: sightings.get(k) for k in ('sent', 'last_sent', 'error')}
        if provider.settings['sightings'] else None,
        'protection': policy['threat']['enabled'],
        'clamav': os.path.isdir('/var/db/clamav'),
    }))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
