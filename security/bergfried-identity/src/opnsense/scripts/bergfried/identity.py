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

    os-bergfried-identity command line, called by configd:

      process         merge events of the agents, expire sessions and update
                      the policies when an address of a relevant user changed
      sessions        JSON for the user monitor
      logoff <addr>   end a session by hand
      entra           read the groups of Microsoft Entra ID used by policies
      radius          let FreeRADIUS write down who logs on with 802.1X
      grouplist       names of all groups, for the settings page
"""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import POLICY_FILE  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib import identity_entra, identity_local  # noqa: E402
from lib import identity_radius  # noqa: E402
from lib.identity_store import IdentityStore  # noqa: E402

SETTINGS = os.environ.get('BERGFRIED_IDENTITY_SETTINGS', '/usr/local/etc/bergfried/identity.json')
CONFIGCTL = '/usr/local/sbin/configctl'
DIRECTORY = [os.path.join(os.path.dirname(os.path.abspath(__file__)), 'identity_groups.php'), 'list']
# do not recompile the policies more often than this
MIN_APPLY_INTERVAL = 30
# written by the logon page of os-bergfried-waf
LOGON_PAGE = os.environ.get('BERGFRIED_LOGON_PAGE', '/var/db/bergfried-waf/logons.jsonl')


def load_settings(filename=SETTINGS):
    try:
        with open(filename) as handle:
            raw = json.load(handle) or {}
    except (OSError, ValueError):
        raw = {}
    try:
        timeout = max(5, int(raw.get('timeout') or 480))
    except ValueError:
        timeout = 480
    return {
        'enabled': raw.get('enabled') == '1',
        'timeout': timeout,
        'ignore': [x.strip() for x in (raw.get('ignore_users') or '').split(',') if x.strip()],
        # users of OpenVPN, IPsec and the captive portal
        'local': raw.get('local_users', '1') == '1',
        # 802.1X: logons at switches and access points
        'radius': raw.get('radius_users') == '1',
        'directory': bool(raw.get('ldap_server')) or raw.get('entra_enabled') == '1',
    }


def policy_entries(policy_file=POLICY_FILE):
    """ users/groups of the enabled policies, one tuple per policy """
    try:
        policy = load_policy(policy_file)
    except Exception:
        return []
    # data loss prevention and HTML filter also work without the policies
    result = [tuple(sorted(x[key])) for x in policy.get('followed', policy.get('dlp', [])) for key in ('users', 'users_exempt') if x[key]]
    if not policy['enabled']:
        return result
    # security policies with nothing but intrusion prevention or URL rules are not among the policies
    items = policy['policies'] + [x for x in policy.get('security', []) if x.get('ips') or (x.get('urls') or '').strip()]
    return result + [tuple(sorted(x['users'])) for x in items if x['enabled'] and x.get('users')]


def apply_policies():
    return subprocess.run([CONFIGCTL, 'bergfried', 'identity'], capture_output=True, text=True).stdout.strip()


def process(store, settings, entries, now=None, apply=apply_policies, local=identity_local):
    now = now or time.time()
    with store.lock():
        radius = identity_radius.collect(now=now, timeout=settings['timeout']) if settings['enabled'] and settings.get('radius') else []
        if settings['enabled'] and settings.get('local'):
            # before the agent events: a connected VPN user wins over an older agent logon
            store.save_local_groups(local.groups())
            store.sync_local(radius + local.collect(), settings['ignore'], now=now)
        else:
            store.save_local_groups({})
            store.sync_local(radius, settings['ignore'], now=now)
        if settings['enabled']:
            store.read_logon_page(LOGON_PAGE)
        used = store.process(settings['timeout'], settings['ignore'], now=now) if settings['enabled'] else 0
        if not settings['enabled']:
            # switched off: no user is known any more
            store.remove_all()
        fingerprint = store.fingerprint(entries)
        state = store.state()
        result = {'events': used, 'applied': False, 'pending': False}
        if fingerprint != state.get('fingerprint'):
            if now - state.get('last_apply', 0) >= MIN_APPLY_INTERVAL:
                state.update(fingerprint=fingerprint, last_apply=now, last_result=apply())
                result['applied'] = True
            else:
                # the next run (cron every minute) applies it
                result['pending'] = True
            store.save_state(state)
        return result


def sessions_report(store, entries):
    sessions = store.sessions()
    groups = store.groups()
    used = {name.lower() for entry in entries for prefix, _, name in (x.partition(':') for x in entry)
            if prefix == 'group'}
    domains = store.domains()
    names = {k: set(g.get('members') or []) for k, g in groups.items()}
    rows = []
    for address, session in sorted(sessions.items(), key=lambda x: (x[1]['user'], x[0])):
        rows.append(dict(session, address=address, domain=domains.long(session.get('domain')),
                         groups=sorted(groups[k].get('name') or k for k in names if domains.is_member(session, names[k]))))
    return {
        'now': time.time(),
        'sessions': rows,
        'agents': store.agents(),
        # local groups only when a policy names them (the directory groups are read for policies anyway)
        'groups': [{'name': g.get('name') or k, 'members': len(g.get('members') or []), 'local': bool(g.get('local')),
                    'synced': g.get('synced'), 'error': g.get('error')} for k, g in sorted(groups.items())
                   if not g.get('local') or k in used],
        'state': store.state(),
        'policies': len(entries),
        'domains': domains.known,
    }


def sync_entra(store, entries, config=None, entra=None):
    """ :return: status for the settings page """
    config = config or identity_entra.settings()
    names = {x[6:].strip() for entry in entries for x in entry if x.startswith('group:') and x[6:].strip()}
    if not config['enabled']:
        store.save_entra_groups({})
        return {'status': 'disabled'}
    entra = entra or identity_entra.Entra(config)
    domains = store.domains().names
    try:
        if not names:
            # nothing to read, but the settings page wants to know whether it works
            entra.group_id('Bergfried test of the connection')
    except identity_entra.GroupMissing:
        pass
    except identity_entra.EntraError as exc:
        return {'status': 'error', 'message': 'Entra ID: %s' % exc}
    groups, message = identity_entra.sync(names, store.entra_groups(), entra, domains)
    store.save_entra_groups(groups)
    return {'status': 'error', 'message': 'Entra ID: %s' % message} if message else {'status': 'ok', 'groups': len(groups)}


def group_list(config=None, entra=None, directory=None):
    if directory is None:
        try:
            directory = json.loads(subprocess.run(DIRECTORY, capture_output=True, text=True, timeout=90).stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            directory = {}
    names, problems = directory.get('groups') or [], [directory['message']] if directory.get('message') else []
    config = config or identity_entra.settings()
    if config['enabled']:
        try:
            names = names + ['%s@entra' % x for x in (entra or identity_entra.Entra(config)).names() if ',' not in x and ':' not in x]
        except identity_entra.EntraError as exc:
            problems.append('Entra ID: %s' % exc)
    return {'status': 'ok' if names or not problems else 'error', 'groups': names, 'message': '; '.join(problems)}


def main(argv):
    command = argv[1] if len(argv) > 1 else 'sessions'
    store = IdentityStore()
    if command == 'process':
        result = process(store, load_settings(), policy_entries())
        print(json.dumps(result))
        return 0
    if command == 'entra':
        print(json.dumps(sync_entra(store, policy_entries())))
        return 0
    if command == 'radius':
        settings = load_settings()
        wanted = settings['enabled'] and settings.get('radius')
        identity_radius.cleanup()
        message = identity_radius.install(wanted)
        good = message in (None, 'installed', 'removed')
        print(json.dumps({'status': 'ok' if good else 'error', 'message': message or ''}))
        return 0
    if command == 'grouplist':
        print(json.dumps(group_list()))
        return 0
    if command == 'sessions':
        settings = load_settings()
        report = sessions_report(store, policy_entries())
        # the page shows the Active Directory parts only when they are used
        report['directory'] = settings['directory'] or bool(report['agents'])
        report['local'] = settings['local']
        print(json.dumps(report))
        return 0
    if command == 'logoff' and len(argv) > 2:
        with store.lock():
            removed = store.remove(argv[2])
        if removed:
            store.save_state(dict(store.state(), last_apply=0))
            process(store, load_settings(), policy_entries())
        print(json.dumps({'removed': removed}))
        return 0
    print('ERROR unknown command %s' % command)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
