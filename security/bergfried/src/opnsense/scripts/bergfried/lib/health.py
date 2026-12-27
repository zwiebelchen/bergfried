"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Watches every minute whether each protection really works, not only whether
    its process runs: a filter without rules, a scanner that misses the test
    virus or a second Suricata that stays silent are failures too.

    A failure counts when two checks in a row see it. Then it is written to the
    event log (and syslog), shown in the status area of OPNsense and on the
    page Overview; our own services are started again. What happens to the
    traffic meanwhile is chosen on the page TLS inspection. For the web proxy
    that choice is carried out here: without a redirection the connections of
    the clients go directly to the servers.
"""
import hashlib
import json
import os
import re
import syslog
import time
import xml.etree.ElementTree as ET

from . import space
from .files import write
from .selftest import SelfTest, run
from .services import Services

STRIKES = 2
# after a start everything loads its rules and signatures first
GRACE = 600
WAF_STATE = '/var/db/bergfried-waf'
REPAIR_EVERY = 10
# minutes, where the repair itself interrupts something
REPAIR_RARELY = {'DNS statistics': 360}
SCAN_EVERY = 300
REPAIR = {
    # it may also hang
    'Deep packet inspection': ('bergfried_dpi', 'restart'),
    'HTML filter': ('bergfried_htmlfilter', 'start'),
    'Data loss prevention': ('bergfried_htmlfilter', 'start'),
    'Web application firewall': ('bergfried_waf', 'start'),
    'Intrusion prevention in decrypted traffic': ('bergfried_htmlfilter', 'repair'),
    # its logger only starts together with Unbound
    'DNS statistics': ('bergfried', 'statistics'),
}


CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
GENERATED = os.environ.get('BERGFRIED_GENERATED', '/usr/local/etc/bergfried')
# settings, and the file that Apply writes from them
APPLIED = {
    'policies': (('Bergfried',), 'policy.json'),
    'TLS inspection': (('BergfriedTls',), 'tls.json'),
    'HTML filter and data loss prevention': (('BergfriedHtmlFilter', 'BergfriedDlp', 'BergfriedCloud', 'BergfriedSandbox'), 'htmlfilter.json'),
}


class Health:
    def __init__(self, policy, state_dir, configctl, runner=run, now=None, selftest=SelfTest, waf_state=WAF_STATE, config=CONFIG, generated=GENERATED, services=None):
        self.services = services or Services(config, runner, configctl)
        self.config, self.generated = config, generated
        self.policy = policy
        self.state_dir = state_dir
        self.configctl = configctl
        self.run = runner
        self.now = now or time.time()
        self.selftest = selftest
        self.file = os.path.join(state_dir, 'health.json')
        self.marker = os.path.join(state_dir, 'tls_bypass')
        self.waf_state = waf_state
        try:
            with open(self.file) as handle:
                self.state = json.load(handle)
        except (OSError, ValueError):
            self.state = {}

    def _uptime(self):
        match = re.search(r'sec = (\d+)', self.run(['/sbin/sysctl', '-n', 'kern.boottime']))
        return self.now - int(match.group(1)) if match else GRACE

    def results(self):
        """ checks of the self test that concern something running """
        test = self.selftest(self.policy, self.state_dir, runner=self.run, now=self.now)
        checks = [test.check_space, test.check_extensions]
        before = self.state.get('scan') or {}
        if before.get('works') and 0 <= self.now - before.get('time', 0) < SCAN_EVERY:
            test.scan_result = (True, before.get('detail', ''))
        checks.append(test.check_scan)
        if self.policy['enabled']:
            checks += [test.check_lists, test.check_resolver, test.check_statistics, lambda: test.check_sni({}), lambda: test.check_ips(test.state('status.json', {}))]
        for check in checks:
            check()
        if test.scan_result is None:
            self.state.pop('scan', None)
        elif test.scan_result[0] is False or not before.get('works') or self.now - before.get('time', 0) >= SCAN_EVERY:
            self.state['scan'] = {'time': self.now, 'works': test.scan_result[0], 'detail': test.scan_result[1]}
        return {x['name']: x for x in test.results if x['status'] in ('ok', 'warn', 'fail')}

    def check(self):
        """ :return: events for failures and recoveries """
        events = []
        before = self.state.get('checks') or {}
        checks = {}
        quiet, low = self._uptime() < GRACE, space.low(self.state_dir)
        for name, item in self.results().items():
            old = before.get(name) or {}
            failed = item['status'] == 'fail'
            count = old.get('count', 0) + 1 if failed else 0
            if low and name in REPAIR_RARELY:
                # the repair restarts something that works, and without space for its settings that does not start again
                count = min(count, STRIKES - 1)
            entry = {'failed': bool(old.get('failed')) and failed, 'detail': item['detail'], 'count': count,
                     'since': old.get('since') or self.now, 'first': (old.get('first') if count > 1 else None) or self.now}
            if failed and count >= STRIKES and not entry['failed'] and not quiet:
                entry.update(failed=True, since=entry['first'])
                events.append(self._event('alert', name, item['detail']))
            elif old.get('failed') and not failed:
                entry['since'] = self.now
                minutes = max(1, round((self.now - old.get('since', self.now)) / 60))
                events.append(self._event('release', name, 'works again after %d minutes' % minutes))
            if failed and name in REPAIR and count >= STRIKES and (count - STRIKES) % REPAIR_RARELY.get(name, REPAIR_EVERY) == 0:
                self.configctl(*REPAIR[name])
            checks[name] = entry
        events.extend(self._revive(checks))
        self._unapplied()
        self.state.update(checks=checks, updated=self.now)
        self._proxy(checks.get('TLS inspection') or {})
        self._waf(checks.get('Web application firewall') or {})
        self._save()
        return events

    def _revive(self, checks):
        """ services that ended, also in the first minutes after a start """
        started = self.services.revive(self.state.setdefault('services', {}), checks.get('Malware scan', {}).get('count', 0) > 0)
        if {'ClamAV', 'C-ICAP'} & set(started):
            # look again at once whether the test virus is found
            self.state.pop('scan', None)
        return [self._event('alert', x, 'did not run or did not work, started again') for x in started]

    def _unapplied(self):
        """
        Settings that were saved but never applied. Above all on the second node of a cluster: the synchronisation only
        brings the settings, until "reconfigure all" the old rules stay in use, and nothing else would tell.
        """
        try:
            root = ET.parse(self.config).getroot().find('OPNsense')
        except (OSError, ET.ParseError):
            return
        known, last = self.state.get('settings') or {}, self.state.get('updated') or self.now
        for name, (sections, filename) in APPLIED.items():
            try:
                written = os.path.getmtime(os.path.join(self.generated, filename))
            except OSError:
                known.pop(name, None)
                continue
            digest = hashlib.sha256()
            for section in sections:
                node = None if root is None else root.find(section)
                for child in [] if node is None else node.iter():
                    # approving a device takes effect without Apply
                    if child.tag != 'approved':
                        digest.update(('%s=%s;' % (child.tag, (child.text or '').strip())).encode())
            old = known.get(name) or {}
            entry = {'digest': digest.hexdigest(), 'changed': old.get('changed', 0)}
            if old and old['digest'] != entry['digest']:
                # applied within the same minute?
                entry['changed'] = 0 if written > last else self.now
            elif written > entry['changed']:
                entry['changed'] = 0
            known[name] = entry
        self.state['settings'] = known

    def _proxy(self, entry):
        """ take the redirection to a dead web proxy away, when the traffic may pass uninspected """
        try:
            with open(os.path.join(self.state_dir, 'tls_rules.json')) as handle:
                rules = json.load(handle)
        except (OSError, ValueError):
            rules = {}
        allowed = rules.get('active') and rules.get('fail_open')
        dead = bool(allowed) and entry.get('count', 0) > 0 and str(entry.get('detail', '')).startswith('Squid')
        bypassed = os.path.exists(self.marker)
        if dead and entry['count'] >= STRIKES and not bypassed:
            with open(self.marker, 'w'):
                pass
            self.configctl('filter', 'reload')
        elif bypassed and not dead:
            os.remove(self.marker)
            self.configctl('filter', 'reload')
        self.state['bypassed'] = os.path.exists(self.marker)

    def _waf(self, entry):
        """ the same for the web application firewall: the port forwards of the administrator apply again """
        marker = os.path.join(self.waf_state, 'bypass')
        try:
            with open(os.path.join(self.waf_state, 'rules.json')) as handle:
                rules = json.load(handle)
        except (OSError, ValueError):
            rules = {}
        dead = bool(rules.get('active') and rules.get('fail_open')) and entry.get('count', 0) >= STRIKES
        if dead != os.path.exists(marker) and os.path.isdir(self.waf_state):
            if dead:
                with open(marker, 'w'):
                    pass
            else:
                os.remove(marker)
            self.configctl('filter', 'reload')

    def _event(self, action, name, detail):
        return {'time': self.now, 'layer': 'health', 'action': action, 'detail': '%s: %s' % (name, detail),
                'severity': 1 if action == 'alert' else None}

    def _save(self):
        try:
            write(self.file, self.state, in_place=True)
        except OSError as exc:
            # the message about it has to go out all the same
            syslog.syslog(syslog.LOG_ERR, 'bergfried: state of the services not saved: %s' % exc)


def load(state_dir):
    try:
        with open(os.path.join(state_dir, 'health.json')) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}
