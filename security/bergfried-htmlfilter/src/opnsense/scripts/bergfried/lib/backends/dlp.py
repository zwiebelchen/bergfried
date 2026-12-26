"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Users, groups and devices of the data loss prevention and the HTML filter: writes the addresses where
    they are logged on, bergfried-icapd reads them within seconds. A file of its
    own, it changes with every logon and holds nothing confidential.
"""
import ipaddress
import json
import os

EXTRA = True
OUTPUT = '/var/db/bergfried-htmlfilter/dlp_users.json'


class Backend:
    name = 'dlp'

    def __init__(self, output=None):
        self.output = output or os.environ.get('BERGFRIED_DLP_USERS', OUTPUT)

    def compile(self, policy, resolutions, resolver, state_dir):
        result = {}
        for item in policy.get('followed', policy.get('dlp', [])):
            if not item['users'] and not item['users_exempt']:
                continue
            entry = {'notes': []}
            for key in ('users', 'users_exempt'):
                addresses, notes = policy['members_of'](item[key]) if item[key] else ([], [])
                entry[key] = sorted(str(ipaddress.ip_network(x, strict=False)) for x in addresses)
                entry['notes'] += notes
            if item['users'] and not entry['users']:
                entry['notes'].append('none of the chosen users is logged on, none of the devices in the network')
            result[item['uuid']] = entry
        content = json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False)
        try:
            with open(self.output) as handle:
                if handle.read() == content:
                    return {}, False
        except (OSError, ValueError):
            if not result:
                return {}, False
        os.makedirs(os.path.dirname(self.output), exist_ok=True)
        os.chmod(os.path.dirname(self.output), 0o755)
        with open(self.output + '.tmp', 'w') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(self.output + '.tmp', 0o644)
        os.replace(self.output + '.tmp', self.output)
        return {}, False
