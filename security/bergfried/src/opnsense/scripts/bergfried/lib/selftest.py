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

    Self test for a real firewall ("configctl bergfried selftest", button in
    Settings): does everything Bergfried generated actually run? Checks pf
    rules and tables, the DNSBL of Unbound, Suricata, the daemons of the
    plugins, list downloads, the event log and the identity agents.
    Each check: {"name", "status": ok|warn|fail|info, "detail"}.
"""
import glob
import http.client
import json
import os
import re
import ssl
import subprocess
import time

from . import space
from .icap import finds_malware
from .ips import push

PFCTL = '/sbin/pfctl'
HTML_STATE = '/var/db/bergfried-htmlfilter'


def run(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def running(name, runner=run):
    return bool(runner(['/bin/pgrep', '-x', name]).strip())


def suricata_runs(runner=run):
    """ the one of OPNsense: there is a second one for decrypted traffic with the same name """
    return bool(runner(['/bin/pgrep', '-F', '/var/run/suricata.pid']).strip())


def _json(path, default=None):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


class SelfTest:
    def __init__(self, policy, state_dir, runner=run, now=None, unbound_dnsbl='/var/unbound/data/dnsbl.json',
                 suricata_rules='/usr/local/etc/suricata/rules/bergfried.rules', crontab='/var/cron/tabs/root',
                 icapd='/usr/local/sbin/bergfried-icapd', html_state=HTML_STATE, waf_state='/var/db/bergfried-waf', unbound_stats='/var/unbound/data/stats'):
        self.unbound_stats = unbound_stats
        self.unbound_db = os.path.join(os.path.dirname(unbound_stats), 'unbound.duckdb')
        self.policy = policy
        self.state_dir = state_dir
        self.run = runner
        self.now = now or time.time()
        self.unbound_dnsbl = unbound_dnsbl
        self.suricata_rules = suricata_rules
        self.crontab = crontab
        self.icapd = icapd
        self.html_state = html_state
        self.waf_state = waf_state
        # (works, detail) of the malware scan, a caller may set a recent one
        self.scan_result = None
        self.results = []

    def add(self, name, status, detail=''):
        self.results.append({'name': name, 'status': status, 'detail': detail})

    def state(self, name, default=None):
        return _json(os.path.join(self.state_dir, name), default)

    def check_compile(self):
        status = self.state('status.json', {})
        if not self.policy['enabled']:
            self.add('Bergfried', 'info', 'disabled in Settings')
            return status
        if not status.get('compiled'):
            self.add('Policies compiled', 'fail', 'never applied, press Apply')
            return status
        warned = [p for p in status.get('policies', {}).values() if p.get('warnings')]
        self.add('Policies compiled', 'warn' if warned else 'ok', '%s, %d active, %d with warnings' % (
            status['compiled'], status.get('active', 0), len(warned)))
        return status

    def check_space(self):
        for path, left, size in space.places(self.state_dir):
            status = space.level((left, size))
            detail = '%s: %d MB of %d MB free' % (path, left / space.MB, size / space.MB)
            if status != 'ok':
                self.add('Disk space', status, detail + (', the event log drops old events, lists and signatures stay as they are; when it is full, nothing can be scanned for malware' if status == 'fail' else ''))
                return
        self.add('Disk space', 'ok', '')

    def check_pf(self):
        compiled = self.state('pf_rules.json', {})
        rules = compiled.get('rules', [])
        tables = set(self.run([PFCTL, '-sT']).split())
        loaded = self.run([PFCTL, '-sr'])
        if not rules and not compiled.get('source_tables'):
            self.add('pf rules', 'info', 'no policy with addresses')
        else:
            missing_tables = [r['table'] for r in rules if r['table'] not in tables]
            missing_rules = [r['table'] for r in rules if '"%s"' % r['table'] not in loaded]
            if missing_tables or missing_rules:
                self.add('pf rules', 'fail', 'not loaded: %s - run Firewall: Diagnostics or press Apply again'
                         % ', '.join(sorted(set(missing_tables + missing_rules))[:5]))
            else:
                counts = []
                for rule in rules[:50]:
                    entries = [x for x in self.run([PFCTL, '-t', rule['table'], '-T', 'show']).split('\n') if x.strip()]
                    counts.append(len(entries))
                empty = len([x for x in counts if x == 0])
                self.add('pf rules', 'warn' if empty else 'ok', '%d rules, %d tables loaded%s' % (
                    len(rules), len(rules), ', %d empty tables' % empty if empty else ''))
        enforce = self.state('enforce.json', {})
        if enforce.get('active'):
            nat = self.run([PFCTL, '-sn'])
            if enforce.get('redirect_dns') and 'bergfried_enf_excl' not in nat:
                self.add('DNS enforcement', 'fail', 'redirect of port 53 not loaded')
            else:
                self.add('DNS enforcement', 'ok', 'active on %s, %d DoH addresses' % (
                    ', '.join(enforce.get('interfaces', [])), enforce.get('doh_ips', 0)))

    def check_dns(self):
        compiled = self.state('dns_policies.json', {})
        policies = compiled.get('policies', [])
        if not policies:
            self.add('DNS layer', 'info', 'no policy with domains')
            return
        if not running('unbound', self.run):
            self.add('DNS layer', 'fail', 'Unbound is not running')
            return
        try:
            with open(self.unbound_dnsbl, 'rb') as handle:
                content = handle.read()
        except (OSError, ValueError):
            self.add('DNS layer', 'fail', 'no blocklist compiled by Unbound (Services: Unbound DNS: Blocklist, Apply)')
            return
        missing = [p['description'] for p in policies if p['id'].encode() not in content]
        if missing:
            self.add('DNS layer', 'fail', 'not in the Unbound blocklist: %s (run "configctl unbound dnsbl")'
                     % ', '.join(missing[:3]))
        else:
            self.add('DNS layer', 'ok', '%d policies in the Unbound blocklist' % len(policies))
        if not os.path.isfile(self.unbound_stats):
            self.add('DNS statistics', 'warn', 'switch the statistics on at Reporting: Unbound DNS, without them the dashboard and the event log show no DNS requests')

    def check_statistics(self):
        """ the logger of OPNsense: without it the dashboard and the event log miss all DNS requests, and nothing else tells """
        if self.state('dns_policies.json', {}).get('policies') and os.path.isfile(self.unbound_stats) and running('unbound', self.run):
            from .report import damage
            wrong = damage(self.unbound_db)
            ok = not wrong and bool(self.run(['/bin/pgrep', '-F', '/var/run/unbound_logger.pid']).strip())
            self.add('DNS statistics', 'ok' if ok else 'fail', 'DNS requests are recorded' if ok
                     else 'the statistics of Unbound are damaged, they start anew: %s' % wrong if wrong else 'the logger of Unbound has ended, DNS requests are missing in the dashboard and the event log')

    def check_sni(self, status):
        layers = [p.get('layers', []) for p in status.get('policies', {}).values()]
        wanted = self.policy.get('sni_layer') and os.path.isfile(self.suricata_rules)
        if not wanted:
            self.add('TLS/QUIC layer', 'info', 'off (Settings)')
            return
        if not self.network_ips():
            self.add('TLS/QUIC layer', 'warn', 'switched off together with Services: Intrusion Detection')
            return
        if not suricata_runs(self.run):
            self.add('TLS/QUIC layer', 'fail', 'Suricata is not running (Services: Intrusion Detection)')
            return
        count = len([x for x in open(self.suricata_rules) if x.startswith(('drop', 'reject', 'alert'))])
        self.add('TLS/QUIC layer', 'ok', '%d Suricata rules, %d policies' % (count, len([x for x in layers if 'sni' in x])))

    def network_ips(self):
        """ is the Suricata of OPNsense switched on? With tunnels only the one for decrypted traffic is enough """
        return bool((self.policy.get('ids') or {}).get('enabled'))

    def check_ips(self, status):
        profiles = status.get('ips') or {}
        if not profiles:
            self.add('Intrusion prevention', 'info', 'no security policy uses a profile')
            return
        rules = max(x['rules'] for x in profiles.values())
        warnings = sorted(set(w for x in profiles.values() for w in x['warnings']))
        if any(x.get('members') for x in self.state('ips.json', {}).get('groups', [])) and not push([]):
            warnings.append('logons reload all rules until Suricata is restarted once')
        if not rules:
            self.add('Intrusion prevention', 'fail', '; '.join(warnings) or 'no rules')
        elif not self.network_ips():
            self.add('Intrusion prevention', 'warn', 'only in decrypted traffic, Services: Intrusion Detection is switched off')
        elif not suricata_runs(self.run):
            self.add('Intrusion prevention', 'fail', 'Suricata is not running (Services: Intrusion Detection)')
        else:
            self.add('Intrusion prevention', 'warn' if warnings else 'ok', '; '.join(
                ['%d policies, %d rules' % (len(profiles), rules)] + warnings[:3]))

    def redirected(self, table):
        """ packets that matched the redirections of a source table, None without such a rule """
        result, ours = None, False
        for line in self.run([PFCTL, '-vsn']).split('\n'):
            if line.startswith(('rdr', 'no rdr', 'nat', 'no nat', 'binat')):
                ours = line.startswith('rdr') and table in line
                if ours:
                    result = result or 0
            elif ours and 'Packets:' in line:
                result += int(re.search(r'Packets:\s*(\d+)', line).group(1))
        return result

    def _dpi_problems(self, stats):
        """ the process runs, but does it also do its work? """
        if 'probe' not in stats or self.now - float(stats.get('started') or 0) < 120:
            # an earlier version, or it has just started
            return []
        problems = []
        if self.now - float(stats.get('updated') or 0) > 180:
            return ['bergfried-dpid does not answer any more']
        if self.now - float(stats['probe'] or 0) > 180:
            problems.append('a test connection is not recognised any more')
        closed = [str(x.get('name')) for x in stats.get('interfaces') or [] if not x.get('open')]
        # a VPN that is switched off has no interface either
        there = set(self.run(['/sbin/ifconfig', '-l']).split())
        blind = [x for x in closed if x in there]
        if blind:
            problems.append('does not see the traffic of %s' % ', '.join(blind))
        rules = [x for x in self.state('dpi_rules.json', {}).get('rules') or [] if x.get('rule') and x['rule'].get('type') in ('block', 'reject')]
        if rules:
            loaded = self.run(['/sbin/pfctl', '-sr'])
            missing = [x for x in rules if not re.search('<%s[:>]' % x['table'], loaded)]
            if loaded and missing:
                problems.append('%d rules are not loaded in pf' % len(missing))
        return problems

    def check_extensions(self):
        dpi = self.policy['extensions'].get('BergfriedDpi')
        if dpi is not None and str(dpi.get('enabled')) == '1':
            rc = ''
            try:
                rc = open('/etc/rc.conf.d/bergfried_dpid').read()
            except OSError:
                pass
            if 'YES' not in rc:
                self.add('Deep packet inspection', 'info', 'enabled, but no policy uses protocol selectors')
            elif not running('bergfried-dpid', self.run):
                self.add('Deep packet inspection', 'fail', 'bergfried-dpid is not running')
            else:
                stats = self.state('dpi_stats.json', {})
                age = self.now - float(stats.get('updated') or 0)
                detail = '%d connections recognised, %d blocked, statistics %d s old' % (
                    stats.get('flows', 0), stats.get('blocked', 0), age)
                good = age < 120
                if str(dpi.get('in_path')) == '1':
                    if self.run(['/sbin/ipfw', 'list', '2900']).strip():
                        detail += ', in the data path (%d packets)' % (stats.get('inline') or {}).get('packets', 0)
                    else:
                        good = False
                        detail += ', but traffic does not pass the daemon (ipfw rule 2900 missing)'
                problems = self._dpi_problems(stats)
                if problems:
                    self.add('Deep packet inspection', 'fail', '; '.join(problems))
                else:
                    self.add('Deep packet inspection', 'ok' if good else 'warn', detail)
        tls = self.state('tls_status.json')
        if tls and tls.get('enabled'):
            if not tls.get('active'):
                self.add('TLS inspection', 'fail', '; '.join(tls.get('problems', [])))
            elif not running('squid', self.run):
                self.add('TLS inspection', 'fail', 'Squid is not running')
            elif not self.listening(self.state('tls_rules.json', {}).get('https_port')):
                self.add('TLS inspection', 'fail', 'Squid runs, but does not accept connections')
            else:
                status, detail = 'warn' if tls.get('notes') else 'ok', ['%d networks inspected' % tls.get('sources', 0)]
                redirected = self.redirected('<bergfried_tls_src>')
                if redirected is None:
                    status = 'fail'
                    detail.append('the redirection to the web proxy is not loaded in pf, press Apply on the page TLS inspection')
                elif redirected == 0 and self.now - max([0] + [float(x.get('last') or 0) for x in (self.filter_stats().get('clients') or {}).values()]) < 3600:
                    # every Apply sets the counter of pf to zero, the filter behind the proxy remembers
                    detail.append('the last page was decrypted within the last hour')
                elif redirected == 0:
                    status = 'warn'
                    detail.append('no connection was redirected since the last filter reload: do the devices send all their traffic '
                                  'through this firewall (VPN: redirect gateway, IPv6 too)?')
                else:
                    detail.append('%d packets redirected since the last filter reload' % redirected)
                self.add('TLS inspection', status, '; '.join(detail + tls.get('notes', [])))
        html = self.policy['extensions'].get('BergfriedHtmlFilter')
        if html is not None and str(html.get('enabled')) == '1':
            ok = running('bergfried-icapd', self.run)
            if not ok and not os.path.exists(self.icapd):
                # the settings outlive the plugin
                self.add('HTML filter', 'warn', 'switched on, but the plugin os-bergfried-htmlfilter is not installed')
            else:
                seen = tls and tls.get('active')
                empty = ok and self.filter_problem()
                self.add('HTML filter', 'fail' if not ok or empty else 'ok' if seen else 'warn', 'bergfried-icapd is not running'
                         if not ok else empty if empty else 'running' if seen else 'running, but TLS inspection is not active')
        if html is not None and str(html.get('ips')) == '1' and os.path.exists(self.icapd):
            rules = self.state(os.path.join('inspection', 'state.json'), {}).get('rules', 0)
            ok = running('bergfried-icapd', self.run) and self.run(['/bin/pgrep', '-F', '/var/run/bergfried_inspection.pid']).strip()
            # reported by Suricata itself, see Mirror::test in bergfried-icapd
            silent = ok and (self.filter_stats().get('inspection') or {}).get('watching') is False
            self.add('Intrusion prevention in decrypted traffic', 'warn' if not rules else 'ok' if ok and not silent else 'fail',
                     'no rules, choose a protection profile in a security policy' if not rules else
                     'bergfried-icapd or the second Suricata is not running' if not ok else
                     'Suricata does not report the test request, it still loads its rules or hangs' if silent else
                     '%d rules, the test request was found' % rules)
        dlp = self.policy['extensions'].get('BergfriedDlp')
        if dlp is not None and str(dlp.get('enabled')) == '1' and os.path.exists(self.icapd):
            ok = running('bergfried-icapd', self.run)
            rules = (self.filter_stats().get('dlp') or {}).get('rules')
            seen = tls and tls.get('active')
            self.add('Data loss prevention', 'fail' if not ok or rules == 0 else 'ok' if seen else 'warn', 'bergfried-icapd is not running' if not ok else
                     'the service has no rules, press Apply on the page Data loss prevention' if rules == 0 else
                     '%s rules' % (rules or 'loading') if seen else 'running, but TLS inspection is not active')
        waf = self.policy['extensions'].get('BergfriedWaf')
        if waf is not None and str(waf.get('enabled')) == '1':
            self.add('Web application firewall', *self.web_attack())
        encdns = self.policy['extensions'].get('BergfriedEncDns')
        if encdns is not None and str(encdns.get('enabled')) == '1':
            active = os.path.isfile('/usr/local/etc/unbound.opnsense.d/bergfried_encdns.conf')
            self.add('Encrypted DNS', 'ok' if active else 'fail', 'DoT/DoH options active in Unbound' if active
                     else 'not active in Unbound, press Apply on Services: Unbound DNS: Encrypted DNS')
        if os.path.isfile('/etc/rc.conf.d/dnsdist') and 'YES' in open('/etc/rc.conf.d/dnsdist').read():
            ok = running('dnsdist', self.run)
            self.add('dnsdist (DoQ/DoH3, ECH filter)', 'ok' if ok else 'fail',
                     'running' if ok else 'not running: Services: Unbound DNS: Encrypted DNS, Apply')
        identity = self.policy['extensions'].get('BergfriedIdentity')
        if identity is not None and str(identity.get('enabled')) == '1':
            base = os.path.join(self.state_dir, 'identity')
            agents = _json(os.path.join(base, 'agents.json'), {})
            sessions = _json(os.path.join(base, 'sessions.json'), {})
            late = [dc for dc, a in agents.items() if self.now - float(a.get('last_seen') or 0) > 300]
            if not agents and not identity.get('ldap_server') and str(identity.get('entra_enabled')) != '1':
                # users of VPN and captive portal need no agent
                self.add('Users', 'ok', '%d users logged on' % len(sessions))
            elif not agents:
                self.add('Users (Active Directory)', 'warn', 'no domain controller agent has reported yet')
            else:
                self.add('Users (Active Directory)', 'warn' if late else 'ok', '%d agents%s, %d users logged on' % (
                    len(agents), ' (silent: %s)' % ', '.join(late) if late else '', len(sessions)))
            errors = [g.get('name', k) for k, g in _json(os.path.join(base, 'groups.json'), {}).items()
                      if g.get('error')]
            if errors:
                self.add('Groups (LDAP)', 'fail', 'not readable: %s' % ', '.join(errors[:5]))

    def listening(self, port):
        return not port or 'squid' in self.run(['/usr/bin/sockstat', '-l', '-p', str(port)])

    def web_attack(self, address=('127.0.0.1', 18443)):
        """ bergfried-wafd checks an attack made for this test in every site """
        rules = _json(os.path.join(self.waf_state, 'rules.json'), {})
        if not rules.get('active'):
            return 'fail', 'switched on, but not active: see the page Web application firewall'
        try:
            connection = http.client.HTTPSConnection(*address, timeout=10, context=ssl._create_unverified_context())
            connection.request('GET', '/', headers={'Host': 'bergfried-check.invalid'})
            sites = json.loads(connection.getresponse().read())['sites']
        except (OSError, ValueError, KeyError, http.client.HTTPException) as exc:
            return 'fail', 'bergfried-wafd does not answer (%s)' % exc
        if not sites or not all(sites.values()):
            return 'fail', 'the test attack was not recognised for %d of %d sites' % (len([x for x in sites.values() if not x]), len(sites))
        return 'ok', '%d sites, the test attack was recognised' % len(sites)

    def filter_stats(self):
        """ written by bergfried-icapd every 30 seconds """
        return _json(os.path.join(self.html_state, 'stats', 'stats.json'), {})

    def filter_problem(self):
        """ a filter that runs without doing anything """
        stats = self.filter_stats()
        if self.now - float(stats.get('updated') or 0) > 180:
            return 'bergfried-icapd runs, but writes no statistics: does it hang?'
        lists = _json(os.path.join(self.html_state, 'icapd.json'), {}).get('lists')
        if lists and not stats.get('hide_rules') and not stats.get('block_rules'):
            return 'bergfried-icapd runs without rules, press Apply on the page HTML filter'
        return ''

    def check_scan(self):
        tls = self.state('tls_status.json', {})
        if not (tls.get('active') and tls.get('malware_scan') and tls.get('icap_response')):
            self.scan_result = None
            return
        if self.scan_result is None:
            self.scan_result = finds_malware(tls['icap_response'])
        self.add('Malware scan', 'ok' if self.scan_result[0] else 'fail', self.scan_result[1])

    def check_resolver(self):
        if self.state('dns_policies.json', {}).get('policies'):
            ok = running('unbound', self.run)
            self.add('DNS policies', 'ok' if ok else 'fail', 'Unbound is running' if ok else 'Unbound is not running')

    def check_lists(self):
        failed, stale = [], []
        for meta_file in glob.glob(os.path.join(self.state_dir, 'lists', '*', '*.json')):
            meta = _json(meta_file, {})
            if meta.get('error'):
                failed.append('%s/%s: %s' % (os.path.basename(os.path.dirname(meta_file)),
                                             os.path.basename(meta_file)[:-5], meta['error']))
                # threats are new every day, the others may be older. Not in use any more: nobody tries it
                limit = 1 if os.path.basename(os.path.dirname(meta_file)) == 'threat' else 3
                if self.now - float(meta.get('last_attempt') or 0) < 2 * 86400 and self.now - float(meta.get('last_success') or 0) > limit * 86400:
                    stale.append(failed[-1] + (', last version of %s' % time.strftime('%Y-%m-%d', time.localtime(meta['last_success'])) if meta.get('last_success') else ', never downloaded'))
        # nobody tries it at all: the job that runs once an hour is missing or breaks off. The file is there after its first run
        try:
            with open(os.path.join(self.state_dir, 'lists_checked')) as handle:
                silent = self.now - float(handle.read().strip() or 0)
        except (OSError, ValueError):
            silent = 0
        if silent > 6 * 3600:
            stale.insert(0, 'nobody has looked for new versions for %d hours' % (silent / 3600))
        if stale:
            self.add('List downloads', 'fail', 'out of date: ' + '; '.join(stale[:5]))
        elif failed:
            self.add('List downloads', 'warn', '; '.join(failed[:5]))
        elif glob.glob(os.path.join(self.state_dir, 'lists', '*', '*.txt')):
            self.add('List downloads', 'ok', 'all lists downloaded')

    def check_events(self):
        state = self.state('collect_state.json')
        try:
            age = self.now - os.path.getmtime(os.path.join(self.state_dir, 'collect_state.json'))
        except OSError:
            age = None
        if state is None or age is None:
            self.add('Event log', 'warn', 'not collected yet (cron runs every minute)')
        else:
            self.add('Event log', 'ok' if age < 300 else 'warn', 'last collected %d s ago' % age)
        try:
            crontab = open(self.crontab).read()
        except OSError:
            crontab = None
        if crontab is not None and 'bergfried collect' not in crontab:
            self.add('Cron jobs', 'warn', 'Bergfried jobs missing in cron, save System: Settings: Cron once')
        devices = self.policy['devices']
        if self.policy['enabled'] and devices['enabled'] and devices['approval'] != 'off':
            loaded = 'bergfried_newdevices' in self.run([PFCTL, '-sT'])
            self.add('Approval of new devices', 'fail' if not loaded else 'ok' if devices['approved'] else 'warn',
                     'table bergfried_newdevices not loaded, press Apply' if not loaded else '%d devices approved' % len(devices['approved'])
                     if devices['approved'] else 'no device is approved yet, nothing is restricted: page Overview')
        quarantine = self.policy.get('quarantine', {})
        if self.policy['enabled'] and quarantine.get('enabled'):
            loaded = 'bergfried_quarantine' in self.run([PFCTL, '-sT'])
            hosts = self.state('quarantine.json', {})
            self.add('Quarantine', 'ok' if loaded else 'fail', '%d clients in quarantine' % len(hosts) if loaded
                     else 'table bergfried_quarantine not loaded, press Apply')

    def run_all(self):
        status = self.check_compile()
        if self.policy['enabled']:
            for check in (self.check_space, self.check_pf, self.check_dns, self.check_statistics, lambda: self.check_sni(status),
                          lambda: self.check_ips(status), self.check_extensions, self.check_scan,
                          self.check_lists, self.check_events):
                try:
                    check()
                except Exception as exc:
                    self.add(getattr(check, '__name__', 'check'), 'fail', 'self test failed: %s' % exc)
        return self.results
