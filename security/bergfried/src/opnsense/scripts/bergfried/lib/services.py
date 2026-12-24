"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Services of OPNsense and its plugins that Bergfried needs and that nobody
    else starts again when they end: web proxy, malware scanner, ICAP service,
    intrusion prevention, name server. Only what is switched on in the
    settings; who wants one of them to stay off switches it off there.

    The order matters: c-icap that starts before ClamAV has loaded its
    signatures finds no scanner, and lets everything pass without a word. So
    it is only started when ClamAV answers, and started again when the test
    virus comes through although both run.
"""
import os
import time
import xml.etree.ElementTree as ET

from . import clamav
from .selftest import running, suricata_runs

# name, switch in the settings, command of configd, program
SERVICES = (
    ('Unbound', 'unboundplus/general/enabled', 'unbound', 'unbound'),
    ('ClamAV', 'clamav/general/enabled', 'clamav', 'clamd'),
    ('C-ICAP', 'cicap/general/enabled', 'cicap', 'c-icap'),
    ('Squid', 'proxy/general/enabled', 'proxy', 'squid'),
    ('Suricata', 'IDS/general/enabled', 'ids', None),
)
# the first minutes, then more and more seldom: a program that ends at once has another problem
TRIES = (1, 2, 4, 8, 16, 32)
# seconds after a change of the settings: whoever saved it is about to start or restart services
SETTLE = 120


class Services:
    def __init__(self, config, runner, configctl, answers=clamav.answers, confirm=clamav.confirm, sleep=time.sleep):
        self.run, self.configctl, self.answers, self.confirm, self.sleep = runner, configctl, answers, confirm, sleep
        try:
            self.root = ET.parse(config).getroot().find('OPNsense')
        except (OSError, ET.ParseError):
            self.root = None
        try:
            self.changed = os.stat(config).st_mtime
        except OSError:
            self.changed = 0

    def enabled(self, path):
        return self.root is not None and self.root.findtext(path) == '1'

    def runs(self, program):
        return running(program, self.run) if program else suricata_runs(self.run)

    def revive(self, state, scan_failed=False):
        """
        :param state: {name: minutes without the service}, changed here
        :param scan_failed: the test virus comes through
        :return: names of the services that were started
        """
        self.confirm()
        started, missing = [], [x for x in SERVICES if self.enabled(x[1]) and not self.runs(x[3])]
        if missing and 0 <= time.time() - self.changed < SETTLE:
            # two starts at once get in the way of each other, and the settings may not be complete yet
            return started
        if missing:
            # just being started again by somebody else?
            self.sleep(5)
            missing = [x for x in missing if not self.runs(x[3])]
        for name, _, command, _ in SERVICES:
            if name not in [x[0] for x in missing]:
                state.pop(name, None)
                continue
            if name == 'C-ICAP' and self.enabled('clamav/general/enabled') and not self.answers():
                continue
            state[name] = state.get(name, 0) + 1
            if state[name] in TRIES or state[name] % 60 == 0:
                self.configctl(command, 'start')
                started.append(name)
        if scan_failed and not missing and self.enabled('cicap/general/enabled') and self.answers():
            state['scan'] = state.get('scan', 0) + 1
            if state['scan'] in TRIES or state['scan'] % 60 == 0:
                self.configctl('cicap', 'restart')
                started.append('C-ICAP')
        elif not scan_failed:
            state.pop('scan', None)
        return started
