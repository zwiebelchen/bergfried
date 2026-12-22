#!/usr/bin/env python3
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

    Generate the selector catalogs dpi.json (protocols) and dpicat.json
    (categories) of os-bergfried-dpi from the protocol list of the daemon:

        tools/gen_dpi_catalog.py /path/to/bergfried-dpid

    Run it after updating the pinned nDPI version (tools/ndpi.version).
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'security', 'bergfried-dpi', 'src', 'opnsense', 'data', 'bergfried', 'catalog')
KEY = re.compile(r'^[a-z0-9_\-.]{1,128}$')
# meaningless as a policy target
SKIP = {'unknown', 'unrated'}


def main(daemon):
    data = json.loads(subprocess.run([daemon, '-l', 'full'], capture_output=True, text=True, check=True).stdout)
    protocols = {}
    categories = {}
    for item in data['protocols']:
        key = item['name'].lower()
        if not KEY.match(key) or key in SKIP:
            continue
        protocols[key] = '%s (%s)' % (item['name'], item['category'])
        cat = item['category'].lower()
        if KEY.match(cat) and cat not in SKIP:
            categories[cat] = item['category'].replace('_', ' ')
    # traffic that nDPI can not name, see classified() in bergfried-dpid.c
    protocols['unknown'] = 'Unknown (not recognised)'
    os.makedirs(OUT, exist_ok=True)
    for name, label, items in (('dpi', 'Protocol (DPI)', protocols), ('dpicat', 'Protocol category (DPI)', categories)):
        with open(os.path.join(OUT, '%s.json' % name), 'w') as handle:
            json.dump({'prefix': name, 'label': label, 'items': dict(sorted(items.items()))}, handle, indent=1)
            handle.write('\n')
    print('%d protocols, %d categories' % (len(protocols), len(categories)))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'bergfried-dpid')
