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

    Bergfried command line, called by configd:
      compile  render policies into backend configuration (filter reload follows)
      update   refresh provider data and replace live pf tables
      status   print the last compiler status
      report   dashboard data for the last <hours> hours (default 24)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import POLICY_FILE, STATE_DIR  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.report import dns_report, dpi_report, pf_report  # noqa: E402


def report(hours):
    policy = load_policy(POLICY_FILE)
    try:
        with open(os.path.join(STATE_DIR, 'status.json')) as handle:
            status = json.load(handle)
    except (OSError, ValueError):
        status = {}
    pf = pf_report([os.path.join(STATE_DIR, 'pf_rules.json'), os.path.join(STATE_DIR, 'dpi_rules.json')])
    policies = []
    for item in policy['policies']:
        info = status.get('policies', {}).get(item['uuid'], {})
        policies.append({
            'uuid': item['uuid'],
            'enabled': item['enabled'],
            'sequence': item['sequence'],
            'action': item['action'],
            'traffic': item['traffic'],
            'description': item['description'] or 'policy %d' % item['sequence'],
            'entries': info.get('entries', 0),
            'layers': info.get('layers', []),
            'pf': pf.get(item['uuid'], {'packets': 0, 'bytes': 0, 'states': 0}),
        })
    return {
        'enabled': policy['enabled'],
        'compiled': status.get('compiled'),
        'dns_forwarders': policy.get('dns_forwarders', []),
        'policies': policies,
        'dns': dns_report(hours),
        'dpi': dpi_report(os.path.join(STATE_DIR, 'dpi_stats.json')),
    }


def main(argv):
    command = argv[1] if len(argv) > 1 else 'status'
    if command in ('compile', 'update'):
        try:
            status, backend = compile_policy(POLICY_FILE, STATE_DIR, update_providers=(command == 'update'))
        except Exception as exc:
            print('ERROR %s' % exc)
            return 1
        if command == 'update':
            backend.apply_tables()
        if command == 'update' and status['dns_changed']:
            # list contents changed: let the DNSBL of Unbound reload
            os.system('/usr/local/sbin/configctl -d unbound dnsbl > /dev/null')
        if command == 'update' and status['sni_changed']:
            os.system('/usr/local/sbin/configctl -d ids reload > /dev/null')
        print('OK %d policies, %d entries%s%s%s' % (
            status['active'], status['entries'], ', dns changed' if status['dns_changed'] else '',
            ', sni changed' if status['sni_changed'] else '',
            ''.join(', %s changed' % x for x in status.get('changed', []))
        ))
        return 0
    if command == 'report':
        try:
            hours = max(1, min(168, int(argv[2]))) if len(argv) > 2 else 24
        except ValueError:
            hours = 24
        try:
            print(json.dumps(report(hours), default=str))
        except Exception as exc:
            import traceback
            print(json.dumps({'error': '%s: %s' % (exc.__class__.__name__, exc),
                              'trace': traceback.format_exc().split('\n')[-6:]}))
        return 0
    if command == 'status':
        try:
            with open(os.path.join(STATE_DIR, 'status.json')) as handle:
                print(handle.read())
        except FileNotFoundError:
            print(json.dumps({}))
        return 0
    print('ERROR unknown command %s' % command)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
