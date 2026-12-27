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
      apply    render, compile and reload everything (after a HA sync)
      schedule apply when a policy schedule started or ended (cron)
      identity users logged on or off: update the policies with users and groups
      learn    addresses of applications from the DNS cache (cron, every minute)
      safesearch  hand the names of SafeSearch to Unbound (restarts it)
      mend     damaged files after a power failure, before the network comes up
      statistics  start the logger of Unbound again, without a damaged database
      collect  event log and quarantine (cron, every minute)
      quarantine        list quarantined hosts (JSON)
      release <address> end a quarantine
      incidents         what belongs together in the event log, per device (JSON), "incidents close <number> <solved|false|open> [note]"
      quota             data volume per user and device (JSON), "quota forgive <who>": from now on again
      central <status|check|push|diff|certificate>  other firewalls that get the policies of this one
      compliance <days> facts for an audit
      history [diff <version> <version|now>]  versions of the settings
      centrallog [fetch]  events of all firewalls in one log
      lists <offer|put> <file>  lists of the central firewall
      eventsafter <id>  events behind this number, for a central firewall
      summary           events of a day in numbers, for a central firewall
      selftest          check that everything generated is active (JSON)
"""
import fcntl
import errno
import json
import os
import sqlite3
import subprocess
import sys
import syslog
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import POLICY_FILE, STATE_DIR, space  # noqa: E402
from lib.apps import app_report  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.report import dns_report, dpi_report, pf_report  # noqa: E402
from lib.safesearch import activate as activate_safesearch  # noqa: E402
from lib.schedule import is_active  # noqa: E402
from lib.events import Collector, EventStore, label_map, load_users, to_syslog  # noqa: E402
from lib.backends.pf import PfBackend  # noqa: E402
from lib.learn import asked_names, dump_cache, learn, look_up, missing_names  # noqa: E402
from lib.quarantine import Quarantine  # noqa: E402
from lib.peer import inbox  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.vulnerabilities import Vulnerabilities  # noqa: E402
from lib.history import History  # noqa: E402
from lib.files import write  # noqa: E402

DNSDIST_ACTIONS = '/usr/local/opnsense/service/conf/actions.d/actions_bergfried_dnsdist.conf'

EVENTS_DB = os.path.join(STATE_DIR, 'events.db')

CHECK_DATABASES = os.path.join(STATE_DIR, 'check_databases')
# gone after a start
MENDED = os.environ.get('BERGFRIED_MENDED', '/var/run/bergfried.mend')
OTHER_STATES = {'/var/db/bergfried-waf': ('bergfried_waf', 'apply'), '/var/db/bergfried-htmlfilter': ('bergfried_htmlfilter', 'apply')}

CONFIGCTL = '/usr/local/sbin/configctl'
SURICATA_YAML = '/usr/local/etc/suricata/suricata.yaml'
SURICATA_PORTS = '/usr/local/etc/suricata/conf.d/bergfried-quic.yaml'
SURICATA_PID = '/var/run/suricata.pid'


def configctl(*args):
    try:
        return subprocess.run([CONFIGCTL] + list(args), capture_output=True, text=True).stdout.strip()
    except OSError as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: configctl %s: %s' % (' '.join(args), exc))
        return ''


def read_status():
    try:
        with open(os.path.join(STATE_DIR, 'status.json')) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def schedule_state(policy):
    """ {uuid: active} of enabled policies with an existing schedule """
    result = {}
    for item in policy['policies']:
        if item['enabled'] and item.get('schedule'):
            timeranges = policy['schedules'].get(item['schedule'])
            result[item['uuid']] = True if timeranges is None else is_active(timeranges)
    return result


def _pf_rules():
    try:
        with open(os.path.join(STATE_DIR, 'pf_rules.json')) as handle:
            return json.load(handle).get('rules', [])
    except (OSError, ValueError):
        return None


def quic_ports(wait=40):
    """
    Suricata only looks for QUIC on port 443 and 80, on others a blocked name would pass. OPNsense reads more settings
    from conf.d. The file stays for good: suricata.yaml names it, and Suricata does not start when it is missing.
    lib/ips.py has a file of its own there. Time of the file: since when suricata.yaml names it. A Suricata that is
    older does not know the setting and is started again, once.
    """
    if not load_policy(POLICY_FILE).get('sni_layer'):
        return
    content = '%YAML 1.1\n---\n# AUTO GENERATED by Bergfried: QUIC on every port, not only 443\napp-layer.protocols.quic.detection-ports.dp: "80, 443, 1024:65535"\n'

    def text(filename):
        try:
            with open(filename) as handle:
                return handle.read()
        except (OSError, ValueError):
            return ''

    def output(*command):
        return subprocess.run(command, capture_output=True, text=True).stdout.strip()
    new = text(SURICATA_PORTS) != content
    if new:
        # also before the intrusion detection is set up, then it knows the setting from the start
        os.makedirs(os.path.dirname(SURICATA_PORTS), exist_ok=True)
        write(SURICATA_PORTS, content, 0o644)
    if not os.path.isfile(SURICATA_YAML):
        return
    if new or SURICATA_PORTS not in text(SURICATA_YAML):
        configctl('template', 'reload', 'OPNsense/IDS')
        if SURICATA_PORTS not in text(SURICATA_YAML):
            return
        os.utime(SURICATA_PORTS)
    # without its pid file a Suricata that is just starting would not be stopped, and a second one started
    for _ in range(max(1, wait // 2)):
        if not output('/bin/pgrep', '-f', 'suricata[.]pid'):
            return
        pid = output('/bin/pgrep', '-F', SURICATA_PID)
        if pid:
            break
        time.sleep(2)
    else:
        return
    age = output('/bin/ps', '-o', 'etimes=', '-p', pid.split()[0])
    if age.isdigit() and time.time() - int(age) + 1 < os.stat(SURICATA_PORTS).st_mtime:
        configctl('ids', 'restart')


def apply_identity():
    """
    after logons/logoffs: the source tables change, pf takes them live; a
    full filter reload only when rules appear or disappear
    """
    before = _pf_rules()
    status, backend = compile_policy(POLICY_FILE, STATE_DIR)
    if _pf_rules() != before:
        configctl('filter', 'reload')
    else:
        backend.apply_tables()
    if status['dns_changed']:
        configctl('unbound', 'dnsbl')
    if status['sni_changed']:
        configctl('ids', 'reload')
    return status


def learn_addresses(seconds=50, pause=10):
    """
    addresses of the applications in pass policies: look into the DNS cache
    every few seconds until cron starts the next run
    """
    names = os.path.join(STATE_DIR, 'learn.json')
    if not os.path.isfile(names) or os.path.getsize(names) <= 2:
        return 0
    with open(os.path.join(STATE_DIR, 'learn.lock'), 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0
        count = 0
        end = time.time() + seconds
        while True:
            lines = dump_cache()
            lines = look_up(missing_names(STATE_DIR, lines, asked_names(pause * 3))) + lines
            changed = learn(STATE_DIR, lines)
            if changed:
                count += len(changed)
                with open(os.path.join(STATE_DIR, 'learned.json')) as handle:
                    PfBackend(STATE_DIR).update_learned(changed, json.load(handle))
            if time.time() + pause > end:
                return count
            time.sleep(pause)


def make_quarantine(policy, pfctl='/sbin/pfctl'):
    """ clients of the quarantine interfaces, never the firewall itself """
    settings = dict(policy['quarantine'], enabled=policy['enabled'] and policy['quarantine']['enabled'])
    resolver = NetworkResolver(policy.get('interfaces'))
    local = []
    for name in settings['interfaces']:
        local.extend(resolver.resolve(name) or [])
    own = []
    for name in (policy.get('interfaces') or {}):
        own.extend(resolver.resolve(name + 'ip') or [])
    exclude = own
    for value in settings['exclude']:
        exclude.extend(resolver.resolve(value) or [])
    return Quarantine(STATE_DIR, dict(settings, exclude=[]), local_networks=local, exclude=exclude, pfctl=pfctl)


def make_quota(policy):
    from lib import devices, quota
    from lib.compiler import make_lookup
    from lib.overview import Overview
    resolver = NetworkResolver(policy.get('interfaces'))
    networks = [x for name in policy.get('interfaces') or {} for x in resolver.resolve(name) or [] if name not in ('wan', 'lo0', 'loopback') and not x.endswith('/0')]
    users = load_users()
    view = Overview(policy, resolver, STATE_DIR, users)
    return quota.Quota(quota.settings(policy), STATE_DIR, devices.by_address(STATE_DIR), {x: view.name_of(x) for x in users if view.name_of(x)}, make_lookup(STATE_DIR), resolver.resolve, networks)


def exchange_state(policy):
    """ high availability: the other firewall knows it after a failover, too """
    from lib import peer
    if policy['enabled'] and peer.wanted():
        quota = make_quota(policy) if int(time.time() / 60) % 5 == 0 else None
        peer.talk(STATE_DIR, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'peer.php'), quota if quota and quota.wanted['enabled'] else None)


def share_lists():
    """ only one firewall downloads the lists """
    from lib import peer
    from lib.central import Central
    if peer.wanted():
        peer.lists(STATE_DIR, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'peer.php'))
    for name, answer in Central(STATE_DIR).give_lists(STATE_DIR).items():
        if isinstance(answer, str):
            syslog.syslog(syslog.LOG_WARNING, 'bergfried: lists not given to %s, it downloads them itself: %s' % (name, answer))


def serve_lists(command, data):
    from lib.share import Shared, serve

    def reload(seconds):
        subprocess.Popen(['/bin/sh', '-c', 'sleep %d; %s -d bergfried update' % (seconds, CONFIGCTL)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    return serve(Shared(STATE_DIR), command, data, reload)


def count_volume(policy):
    """ page Data volume, a failure there does not stop the event log """
    try:
        item = make_quota(policy)
        events = item.run()
        if item.changed:
            # the policies follow who has no time left
            apply_identity()
        return events
    except Exception as exc:
        note_trouble(exc)
        syslog.syslog(syslog.LOG_ERR, 'bergfried: %s' % exc)
        return []


def make_incidents(policy):
    from lib import devices
    from lib.incidents import Incidents
    from lib.overview import Overview
    resolver = NetworkResolver(policy.get('interfaces'))
    view = Overview(policy, resolver, STATE_DIR, load_users())
    own = [x for name in policy.get('interfaces') or {} for x in resolver.resolve(name + 'ip') or []]
    known = devices.by_address(STATE_DIR)
    return Incidents(STATE_DIR, [x[1] for x in view.networks()], own, known, lambda x: known.get(x, {}).get('name', ''))


def find_incidents(policy):
    """ page Incidents, a failure there does not stop the event log """
    if not policy['incidents']['enabled']:
        return []
    try:
        store, work = EventStore(EVENTS_DB), make_incidents(policy)
        try:
            return work.update(store.db)
        finally:
            store.close()
            work.close()
    except Exception as exc:
        note_trouble(exc)
        syslog.syslog(syslog.LOG_ERR, 'bergfried: incidents: %s' % exc)
        return []


def mail_incidents(policy, events):
    from lib import mail
    letter = mail.incidents(policy['mail'], events, policy['hostname']) if policy['incidents']['mail'] else None
    if letter is not None:
        try:
            mail.send(policy['mail'], letter)
        except Exception as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: mail not sent (%s)' % exc)


def note_trouble(exc):
    """ a damaged database is put aside with the next collect (lib/mend.py), pages that show it cannot do that """
    if isinstance(exc, sqlite3.DatabaseError) and not isinstance(exc, sqlite3.OperationalError):
        try:
            with open(CHECK_DATABASES, 'w'):
                pass
        except OSError:
            pass


def keep_events(events, retention=None):
    """ the event log must not stop anything else: a damaged one starts anew, on a full disk the events only go to syslog """
    for again in (True, False):
        try:
            store = EventStore(EVENTS_DB, space.low(STATE_DIR))
            try:
                if retention is not None:
                    store.purge(retention)
                    if store.low:
                        store.shrink()
                store.add(events)
            finally:
                store.close()
            return True
        except (sqlite3.Error, OSError) as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: event log: %s' % exc)
            work = make_mend()
            if isinstance(exc, sqlite3.OperationalError) or not again or not work.databases():
                return False
            work.remember()


def make_mend():
    from lib.mend import Mend
    return Mend(STATE_DIR, os.path.dirname(POLICY_FILE), OTHER_STATES, MENDED)


def mend(early=False):
    """ after a power failure: put damaged files aside and generate them again  :return: events """
    work = make_mend()
    found, started = work.run(early), work.started
    if os.path.exists(CHECK_DATABASES) and not early:
        os.unlink(CHECK_DATABASES)
        work.databases()
    if found:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: damaged files: %s' % ', '.join(found))
    if early:
        return []
    if work.templates and not space.full(STATE_DIR):
        for name in sorted(set(work.templates)):
            configctl('template', 'reload', 'OPNsense/%s' % name)
    try:
        if found:
            apply(render=False)
        elif started and os.path.exists(POLICY_FILE):
            # tables and lists of the last run may be older than the settings
            apply_identity()
    except Exception as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: %s' % exc)
    for action in dict.fromkeys(work.actions):
        configctl(*action)
    return [{'time': time.time(), 'layer': 'health', 'action': 'alert', 'src': None, 'dst': None, 'user': None, 'severity': 1,
             'detail': 'Stored files: damaged, probably by a power failure, and replaced: %s' % ', '.join(found)}] if found else []


def repair_statistics(restore='/usr/local/opnsense/scripts/unbound/restore_db.py'):
    """ the logger of Unbound does not start with a damaged database, and nobody else puts it aside """
    from lib.report import UNBOUND_DB, damage, unusable
    wrong = damage() or unusable(UNBOUND_DB)
    if wrong:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: statistics of Unbound: %s' % wrong)
        work = make_mend()
        work.set_aside(UNBOUND_DB)
        work.set_aside(UNBOUND_DB + '.wal')
        try:
            # the copy that OPNsense makes once a day
            subprocess.run([sys.executable, restore], capture_output=True, timeout=300)
        except (OSError, subprocess.SubprocessError) as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: statistics of Unbound not restored: %s' % exc)
        work.found.append('unbound.duckdb (statistics of DNS, from the copy of the last day or anew)')
        work.remember()
    else:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: the logger of Unbound has ended, its database is fine: Unbound starts again')
    configctl('unbound', 'restart')
    return 'damaged, replaced' if wrong else 'started again'


def store_events(policy, events):
    if events:
        keep_events(events)
        if policy['logging']['syslog']:
            syslog.openlog('bergfried', syslog.LOG_PID, syslog.LOG_LOCAL4)
            for event in events:
                syslog.syslog(syslog.LOG_WARNING, to_syslog(event))


def mail_failures(policy, events):
    from lib import mail
    letter = mail.failures(policy['mail'], events, policy['hostname'])
    if letter is not None:
        try:
            mail.send(policy['mail'], letter)
        except Exception as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: mail not sent (%s)' % exc)


def find_devices(policy, followed):
    """ :param followed: does a policy name a device?  :return: number of new devices """
    from lib import devices, mail
    from lib.overview import Overview
    settings = policy['devices']
    before = {k: v['mac'] for k, v in devices.by_address(STATE_DIR).items()}
    new = devices.refresh(Overview(policy, NetworkResolver(policy.get('interfaces')), STATE_DIR).networks(), STATE_DIR)
    devices.restrict(settings, STATE_DIR)
    events = devices.events(new, settings)
    store_events(policy, events if settings['report'] else [])
    if followed and before != {k: v['mac'] for k, v in devices.by_address(STATE_DIR).items()}:
        apply_identity()
    letter = mail.new_devices(policy['mail'], events, policy['hostname']) if settings['mail'] else None
    if letter is not None:
        try:
            mail.send(policy['mail'], letter)
        except Exception as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: mail not sent (%s)' % exc)
    return len(new)


def mail_report(policy, test=False):
    """ :return: what happened, for the button on the page """
    from lib import mail
    from lib.health import load
    settings = policy['mail']
    if not test and not mail.due(settings, time.time()):
        return 'OK nothing to send'
    problem = mail.problem(settings)
    if problem:
        return 'ERROR ' + problem
    store = EventStore(EVENTS_DB)
    try:
        hours = 24 if settings['interval'] == 'daily' else 168
        letter = mail.report(settings, store, load(STATE_DIR), sorted(make_quarantine(policy, pfctl=None).hosts), dns_report(hours),
                             policy['hostname'], test=test)
        mail.send(settings, letter)
    except Exception as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: mail not sent (%s)' % exc)
        return 'ERROR %s' % exc
    finally:
        store.close()
    return 'OK sent to %s' % ', '.join(settings['recipients'])


def check_health(policy):
    from lib.health import Health
    try:
        return Health(policy, STATE_DIR, configctl).check()
    except Exception as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: the health check failed (%s)' % exc)
        return []


def collect(policy, write_syslog=True, damage=()):
    """ :param damage: events about damaged files """
    collector = Collector(STATE_DIR, policy, label_map(STATE_DIR), load_users())
    events = collector.collect(include_pass=policy['logging']['pass'])
    quarantine = make_quarantine(policy)
    quarantine.learn(inbox(STATE_DIR))
    events.extend(quarantine.process(events))
    events.extend(count_volume(policy))
    failed = list(damage) + check_health(policy)
    events.extend(failed)
    keep_events(events, policy['logging']['retention'])
    try:
        collector.save()
    except OSError as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: place in the logs not saved: %s' % exc)
    found = find_incidents(policy)
    if found:
        # serious enough to isolate the device?
        found.extend(make_quarantine(policy).process(found))
        keep_events(found)
        events.extend(found)
    try:
        exchange_state(policy)
    except Exception as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: state not exchanged: %s' % exc)
    mail_failures(policy, failed)
    mail_incidents(policy, found)
    if write_syslog and policy['logging']['syslog'] and events:
        syslog.openlog('bergfried', syslog.LOG_PID, syslog.LOG_LOCAL4)
        for event in events:
            syslog.syslog(syslog.LOG_NOTICE if event['action'] != 'alert' else syslog.LOG_WARNING, to_syslog(event))
    return events


def apply(render=True):
    """ same steps as Apply in the GUI (Api/ServiceController) """
    if render:
        configctl('template', 'reload', 'OPNsense/Bergfried')
    status, backend = compile_policy(POLICY_FILE, STATE_DIR)
    if 'enforce' in status.get('changed', []) and os.path.isfile(DNSDIST_ACTIONS):
        # HTTPS record filter (ECH) of the DNS enforcement: dnsdist of os-bergfried-dnsdist
        configctl('bergfried_dnsdist', 'apply')
    configctl('filter', 'reload')
    # first the names, then the restart: Unbound reads them at its start, and after that only once a minute
    if status['dns_changed']:
        configctl('unbound', 'dnsbl')
    if 'safesearch' in status.get('changed', []):
        activate_safesearch(STATE_DIR)
    if status['sni_changed']:
        configctl('ids', 'reload')
    quic_ports()
    return status


def safe_app_report(hours):
    """ an unreadable catalog must not take the whole dashboard down """
    try:
        return app_report(hours)
    except Exception as exc:
        syslog.syslog(syslog.LOG_ERR, 'bergfried: application overview failed (%s)' % exc)
        return {'available': False}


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
        'apps': safe_app_report(hours),
        'dpi': dpi_report(os.path.join(STATE_DIR, 'dpi_stats.json')),
        'events': events_summary(hours),
    }


def events_summary(hours):
    if not os.path.isfile(EVENTS_DB):
        return {'available': False}
    store = EventStore(EVENTS_DB)
    try:
        return dict(store.summary(hours), available=True)
    finally:
        store.close()


def main(argv):
    command = argv[1] if len(argv) > 1 else 'status'
    if command in ('compile', 'update'):
        try:
            status, backend = compile_policy(POLICY_FILE, STATE_DIR, update_providers=(command == 'update'))
        except Exception as exc:
            # with another code configd replaces the reason by "Execute error"
            print('ERROR %s' % exc)
            return 0
        if command == 'update':
            # lib/selftest.py notices when this does not happen any more
            with open(os.path.join(STATE_DIR, 'lists_checked'), 'w') as handle:
                handle.write('%d\n' % time.time())
            backend.apply_tables()
            Vulnerabilities(STATE_DIR).refresh()
        if command == 'update' and status['dns_changed']:
            # list contents changed: let the DNSBL of Unbound reload
            os.system('/usr/local/sbin/configctl -d unbound dnsbl > /dev/null')
        if command == 'update' and status['sni_changed']:
            os.system('/usr/local/sbin/configctl -d ids reload > /dev/null')
        if command == 'update':
            quic_ports()
        if command == 'update' and 'safesearch' in status.get('changed', []):
            activate_safesearch(STATE_DIR)
        if command == 'update':
            try:
                share_lists()
            except Exception as exc:
                syslog.syslog(syslog.LOG_ERR, 'bergfried: lists not shared (%s)' % exc)
        print('OK %d policies, %d entries%s%s%s' % (
            status['active'], status['entries'], ', dns changed' if status['dns_changed'] else '',
            ', sni changed' if status['sni_changed'] else '',
            ''.join(', %s changed' % x for x in status.get('changed', []))
        ))
        return 0
    if command in ('apply', 'schedule'):
        if command == 'schedule':
            current = schedule_state(load_policy(POLICY_FILE))
            if current == read_status().get('schedule_state', {}):
                print('OK schedules unchanged')
                return 0
        try:
            status = apply(render=(command == 'apply'))
        except Exception as exc:
            print('ERROR %s' % exc)
            return 0
        print('OK %d policies, %d entries applied' % (status['active'], status['entries']))
        return 0
    if command == 'identity':
        try:
            status = apply_identity()
        except Exception as exc:
            print('ERROR %s' % exc)
            return 1
        print('OK %d policies with users' % len([x for x in status['policies'].values() if 'users' in x]))
        return 0
    if command == 'learn':
        print('OK %d tables updated' % learn_addresses())
        return 0
    if command == 'suricata':
        quic_ports()
        print('OK')
        return 0
    if command == 'safesearch':
        if activate_safesearch(STATE_DIR):
            print('OK')
            return 0
        print('ERROR Unbound did not start with SafeSearch, the change was taken back')
        return 0
    if command == 'vulnerabilities':
        work = Vulnerabilities(STATE_DIR)
        what = argv[2] if len(argv) > 2 else ''
        if what == 'import':
            print(json.dumps({'reports': work.import_spool()}))
        elif what == 'forget':
            work.forget(argv[3] if len(argv) > 3 else None)
            print(json.dumps({'status': 'ok'}))
        else:
            print(json.dumps(work.report()))
        return 0
    if command == 'mend':
        mend(early=True)
        return 0
    damage = mend() if command == 'collect' else []
    if command == 'collect' and not os.path.exists(POLICY_FILE):
        # just being installed, the first Apply or the next start writes it
        print('OK not set up yet')
        return 0
    if command == 'collect':
        pending = os.path.join(STATE_DIR, 'central', 'pending.json')
        if os.path.exists(pending):
            # settings of a central firewall that was never heard of again, even after a restart
            subprocess.run([os.path.join(os.path.dirname(os.path.abspath(__file__)), 'remote_apply.php'), 'check'], capture_output=True)
        try:
            History(STATE_DIR).update()
        except (OSError, ValueError, SyntaxError) as exc:
            # being saved right now, or the disk is full: the events are more important
            syslog.syslog(syslog.LOG_WARNING, 'bergfried: no new version of the settings (%s)' % exc)
        events = collect(load_policy(POLICY_FILE), damage=damage)
        print('OK %d events' % len(events))
        return 0
    if command == 'lists' and len(argv) > 3 and argv[2] in ('offer', 'put'):
        from lib import peer
        if not peer.NAME.match(argv[3]):
            return 1
        filename = os.path.join('/tmp', argv[3])
        with open(filename) as handle:
            data = json.load(handle)
        os.unlink(filename)
        print(json.dumps(serve_lists(argv[2], data)))
        return 0
    if command == 'eventsafter' and len(argv) > 2:
        store = EventStore(EVENTS_DB)
        print(json.dumps(store.after(int(argv[2]))))
        store.close()
        return 0
    if command == 'centrallog':
        from lib import centrallog
        from lib.central import Central
        central = Central(STATE_DIR)
        if not centrallog.wanted(central.root):
            centrallog.remove(STATE_DIR)
            print(json.dumps([]))
            return 0
        with open(os.path.join(STATE_DIR, 'centrallog.lock'), 'w') as lock:
            log = centrallog.CentralLog(STATE_DIR)
            if len(argv) > 2:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    log.fetch(central, EVENTS_DB, load_policy(POLICY_FILE)['logging']['retention'])
                except BlockingIOError:
                    # the one before is still busy
                    pass
            print(json.dumps(log.status()))
            log.close()
        return 0
    if command == 'compliance':
        from lib.compliance import Compliance
        from lib.health import load
        print(json.dumps(Compliance(load_policy(POLICY_FILE), STATE_DIR, load(STATE_DIR), argv[2] if len(argv) > 2 else 30).build()))
        return 0
    if command == 'history':
        history = History(STATE_DIR)
        try:
            print(json.dumps(history.diff(*argv[3:5]) if len(argv) > 3 and argv[2] == 'diff' else history.list()))
        except ValueError as exc:
            print(json.dumps({'error': str(exc)}))
        return 0
    if command == 'quarantine':
        print(json.dumps(make_quarantine(load_policy(POLICY_FILE), pfctl=None).hosts))
        return 0
    if command == 'release' and len(argv) > 2:
        event = make_quarantine(load_policy(POLICY_FILE)).release(argv[2])
        if event:
            store = EventStore(EVENTS_DB)
            store.add([dict({f: None for f in ('policy_uuid', 'policy', 'user', 'dst', 'dport', 'proto',
                                                'severity')}, **event)])
            store.close()
        print(json.dumps({'released': event is not None}))
        return 0
    if command == 'incidents':
        work = make_incidents(load_policy(POLICY_FILE))
        if len(argv) > 4 and argv[2] == 'close':
            print(json.dumps({'status': 'ok' if work.close_incident(int(argv[3]), argv[4], argv[5] if len(argv) > 5 else '') else 'failed'}))
        else:
            print(json.dumps({'rows': work.list()}))
        work.close()
        return 0
    if command == 'statistics':
        print('OK ' + repair_statistics())
        return 0
    if command == 'behavior':
        from lib.behavior import check
        policy = load_policy(POLICY_FILE)
        try:
            events = check(policy, STATE_DIR, load_users())
        except Exception as exc:
            # the database of Unbound, which is damaged or cannot be opened without space on the disk: next time
            syslog.syslog(syslog.LOG_ERR, 'bergfried: suspicious behaviour not checked: %s' % exc)
            print('ERROR %s' % exc)
            return 0
        store_events(policy, events)
        print('OK %d new' % len(events))
        return 0
    if command == 'devices':
        from lib import devices
        policy = load_policy(POLICY_FILE)
        if not (policy['enabled'] and policy['devices']['enabled']):
            devices.restrict(dict(policy['devices'], enabled=False), STATE_DIR)
            print('OK switched off')
            return 0
        wanted = {x.split(':', 1)[1] for y in policy['policies'] + policy.get('security', []) if y['enabled']
                  for x in y.get('users') or [] if x.startswith('device:')} | {
                      x for y in policy['followed'] for x in y['users'] + y['users_exempt'] if x.startswith('device:')}
        if not wanted and policy['devices']['approval'] == 'off' and int(time.time() / 60) % 5 and len(argv) < 3:
            # every minute only while a policy follows a device or new ones are restricted
            print('OK not due')
            return 0
        with open(os.path.join(STATE_DIR, 'devices.lock'), 'w') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | (0 if len(argv) > 2 else fcntl.LOCK_NB))
            except OSError:
                print('OK runs already')
                return 0
            count, end = 0, time.time() + 40
            while True:
                count += find_devices(policy, bool(wanted))
                # with approvals a new device must not have a minute without restrictions
                if policy['devices']['approval'] == 'off' or len(argv) > 2 or time.time() + 15 > end:
                    break
                time.sleep(15)
                policy = load_policy(POLICY_FILE)
        print('OK %d new' % count)
        return 0
    if command == 'peer' and len(argv) > 2:
        from lib import peer
        if not peer.NAME.match(argv[2]):
            return 1
        filename = os.path.join('/tmp', argv[2])
        with open(filename) as handle:
            data = json.load(handle)
        os.unlink(filename)
        if data.get('lists'):
            print(json.dumps(serve_lists(*data['lists'][:2])))
            return 0
        policy = load_policy(POLICY_FILE)
        quota = make_quota(policy) if data.get('usage') is not None else None
        answer = peer.own(STATE_DIR, quota)
        print(json.dumps(answer) if policy['enabled'] and peer.accept(STATE_DIR, data, quota) else '')
        return 0
    if command == 'quota':
        # list, or forgive one: what was used up to now does not count any more
        item = make_quota(load_policy(POLICY_FILE))
        if len(argv) > 3 and argv[2] == 'forgive':
            item.forgive(argv[3])
            count_volume(load_policy(POLICY_FILE))
            print(json.dumps({'status': 'ok'}))
        elif len(argv) > 2 and argv[2] == 'apply':
            # the policies of the time limits
            apply_identity()
            policy = load_policy(POLICY_FILE)
            store_events(policy, count_volume(policy))
            print('OK')
        else:
            print(json.dumps(item.status()))
        return 0
    if command == 'known':
        from lib import devices
        print(json.dumps(sorted((devices.load(STATE_DIR) or {}).get('devices', {}))))
        return 0
    if command == 'mail':
        result = mail_report(load_policy(POLICY_FILE), test=len(argv) > 2 and argv[2] == 'test')
        print(result)
        return 0
    if command == 'health':
        from lib.health import load
        state = load(STATE_DIR)
        state['failed'] = [dict(name=k, detail=v['detail'], since=v['since']) for k, v in (state.get('checks') or {}).items() if v['failed']]
        state['age'] = time.time() - state['updated'] if state.get('updated') else None
        print(json.dumps(state))
        return 0
    if command == 'summary':
        # for a central firewall: numbers only
        store = EventStore(EVENTS_DB)
        rows = store.summary(24)['by_layer']
        store.close()
        print(json.dumps({x: sum(y['count'] for y in rows if y['action'] == x) for x in ('block', 'alert')}))
        return 0
    if command == 'central':
        from lib.central import Central, RemoteError, certificate
        try:
            if argv[2] == 'certificate':
                print(json.dumps({'fingerprint': certificate(argv[3])}))
                return 0
            central = Central(STATE_DIR)
            result = {'status': central.status, 'check': lambda: {'results': central.check()},
                      'push': lambda: central.push(*argv[3:7]), 'diff': lambda: central.diff(argv[3])}[argv[2]]()
        except (RemoteError, OSError, ValueError) as exc:
            result = {'error': str(exc)}
        print(json.dumps(result))
        return 0
    if command == 'choices':
        from lib import choices
        policy = load_policy(POLICY_FILE)
        print(json.dumps(choices.collect(policy, NetworkResolver(policy.get('interfaces')), STATE_DIR, load_users())))
        return 0
    if command == 'overview':
        from lib.overview import Overview
        policy = load_policy(POLICY_FILE)
        print(json.dumps(Overview(policy, NetworkResolver(policy.get('interfaces')), STATE_DIR, load_users()).build()))
        return 0
    if command == 'selftest':
        from lib.selftest import SelfTest
        print(json.dumps(SelfTest(load_policy(POLICY_FILE), STATE_DIR).run_all()))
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
        print(json.dumps(read_status()))
        return 0
    print('ERROR unknown command %s' % command)
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv))
    except sqlite3.DatabaseError as problem:
        note_trouble(problem)
        syslog.syslog(syslog.LOG_ERR, 'bergfried: %s: %s' % (' '.join(sys.argv[1:3]), problem))
        if isinstance(problem, sqlite3.OperationalError):
            # busy or no space on the disk, nothing is damaged
            print(json.dumps({'error': str(problem)}))
            sys.exit(0)
        print(json.dumps({'error': 'stored data cannot be read (%s), it is repaired within a minute' % problem}))
        sys.exit(1)
    except OSError as problem:
        if problem.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise
        # the page Overview tells it, too
        syslog.syslog(syslog.LOG_ERR, 'bergfried: %s: %s' % (' '.join(sys.argv[1:3]), problem))
        print('ERROR %s' % problem)
