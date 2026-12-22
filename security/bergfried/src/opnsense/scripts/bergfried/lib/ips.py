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

    Intrusion prevention per security policy.

    Suricata knows one rule set for all traffic. Bergfried downloads the rules
    of Emerging Threats Open (the archive OPNsense uses itself), selects the
    ones of a profile and writes a copy limited to the networks of the policy
    to rules/bergfried-ips.rules, which OPNsense installs like any local rule
    set. Suricata itself stays untouched.

      clients  malware, phishing, attacks on browsers and applications
      servers  attacks on web, mail, file and database servers
      dmz      both, blocks medium severity too
      patch    only rules for known vulnerabilities (CVE), blocks all of them

    What blocks: rules with high severity, judged by their authors. Everything
    else reports. With "only report" nothing blocks.

    Networks: the first policy that holds an address decides, so the networks
    of later policies are reduced. Policies with the same profile share one
    copy. Copies get own numbers: BASE + group * SPAN + original number.
"""
import hashlib
import io
import ipaddress
import json
import os
import re
import syslog
import tarfile
import time
import urllib.error
import urllib.request

RULES_FILE = '/usr/local/etc/suricata/rules/bergfried-ips.rules'
OPNSENSE_SOURCE = '/usr/local/opnsense/scripts/suricata/metadata/rules/et-open.xml'
URL = 'https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz'
USER_AGENT = 'OPNsense-bergfried/0.22'
MIN_INTERVAL = 24 * 3600
RETRY_AFTER_FAILURE = 3600
BASE = 1000000000
SPAN = 10000000
MAX_GROUPS = 90
MAX_NETS = 200

COMMON = ['malware', 'coinminer', 'attack_response', 'shellcode', 'worm']
FILES = {
    'clients': COMMON + ['phishing', 'exploit_kit', 'current_events', 'web_client', 'mobile_malware', 'activex',
                         'user_agents', 'adware_pup', 'exploit', 'threatview_CS_c2'],
    'servers': COMMON + ['exploit', 'web_server', 'web_specific_apps', 'sql', 'dos', 'scan', 'ftp', 'smtp', 'imap', 'pop3',
                         'telnet', 'tftp', 'snmp', 'rpc', 'voip', 'netbios'],
}
FILES['dmz'] = sorted(set(FILES['clients'] + FILES['servers']))
# reports about ordinary traffic, retired rules, address lists (threat protection has them in pf)
NEVER = {'deleted', 'retired', 'info', 'policy', 'games', 'chat', 'hunting', 'icmp', 'icmp_info', 'inappropriate', 'p2p', 'ja3',
         'dyn_dns', 'file_sharing', 'remote_access', 'ta_abused_services', 'botcc', 'botcc.portgrouped', 'ciarmy',
         'compromised', 'drop', 'dshield', 'tor'}
CLIENT_TARGETS = ('client', 'smb_client', 'mobile_client')
HOME_VARS = {'HOME_NET', 'HTTP_SERVERS', 'SMTP_SERVERS', 'SQL_SERVERS', 'DNS_SERVERS', 'TELNET_SERVERS', 'DC_SERVERS',
             'DNP3_SERVER', 'DNP3_CLIENT', 'MODBUS_CLIENT', 'MODBUS_SERVER', 'ENIP_CLIENT', 'ENIP_SERVER'}
# old rules without a severity: block these kinds
STRONG = {'command-and-control', 'domain-c2', 'trojan-activity', 'exploit-kit', 'credential-theft', 'coin-mining',
          'targeted-activity', 'successful-admin', 'attempted-admin', 'shellcode-detect', 'web-application-attack'}
OPTION = re.compile(r'([a-zA-Z0-9_.\-]+)\s*(?::\s*((?:[^;\\"]|\\.|"(?:[^"\\]|\\.)*")*))?;')


# ------------------------------------------------------------------ rules

def split_header(rule):
    """ (action, protocol, source, port, direction, destination, port, options) or None """
    start = rule.find('(')
    if start < 0 or not rule.rstrip().endswith(')'):
        return None
    words, depth, word = [], 0, ''
    for char in rule[:start]:
        if char in ' \t' and depth == 0:
            if word:
                words.append(word)
            word = ''
            continue
        depth += {'[': 1, ']': -1}.get(char, 0)
        word += char
    if word:
        words.append(word)
    if len(words) != 7 or words[4] not in ('->', '<>') or words[0] not in ('alert', 'drop', 'reject'):
        return None
    return words + [rule.rstrip()[start + 1:-1].strip()]


class Rule:
    __slots__ = ('group', 'enabled', 'head', 'options', 'sid', 'metadata', 'classtype', 'cve', 'sets', 'needs',
                 'noalert', 'usable')

    def __init__(self, line, group):
        self.group = group
        self.enabled = not line.startswith('#')
        parts = split_header(line.lstrip('# '))
        if parts is None:
            raise ValueError('not a rule')
        self.head, self.options = parts[:7], parts[7]
        self.sid, self.classtype, self.cve = 0, '', False
        self.metadata, self.sets, self.needs = {}, set(), set()
        self.noalert, self.usable = False, True
        for name, value in OPTION.findall(self.options):
            value = value.strip()
            if name == 'sid':
                self.sid = int(value)
            elif name == 'classtype':
                self.classtype = value
            elif name == 'reference' and value.lower().startswith('cve'):
                self.cve = True
            elif name == 'noalert':
                self.noalert = True
            elif name == 'metadata':
                for item in value.split(','):
                    key, _, val = item.strip().partition(' ')
                    self.metadata.setdefault(key.lower(), val.strip().lower())
                    if key.lower() == 'cve':
                        self.cve = True
            elif name == 'flowbits':
                action, _, bits = value.partition(',')
                bits = set(x.strip() for x in bits.split('|') if x.strip())
                if action.strip() == 'noalert':
                    self.noalert = True
                elif action.strip() in ('set', 'toggle'):
                    self.sets |= bits
                elif action.strip() == 'isset':
                    self.needs |= bits
            elif name in ('lua', 'luajit', 'dataset', 'datarep', 'filestore', 'iprep'):
                self.usable = False     # files next to the rules, not part of the copy
        if not 0 < self.sid < SPAN:
            raise ValueError('sid')


def parse_archive(payload):
    """ all rules of an Emerging Threats archive """
    result = []
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as tar:
        for member in tar:
            name = os.path.basename(member.name)
            if not member.isfile() or not name.endswith('.rules'):
                continue
            group = re.sub(r'^emerging-', '', name[:-len('.rules')])
            for line in tar.extractfile(member).read().decode('utf-8', 'replace').split('\n'):
                if 'sid:' in line:
                    try:
                        result.append(Rule(line.strip(), group))
                    except ValueError:
                        continue
    return result


def in_profile(rule, profile):
    if not rule.enabled or not rule.usable or rule.group in NEVER:
        return False
    if profile == 'patch':
        return rule.cve
    if rule.group not in FILES[profile]:
        return False
    if profile == 'clients' and rule.group == 'exploit':
        return rule.metadata.get('attack_target', '').startswith(CLIENT_TARGETS)
    return True


def blocks(rule, profile):
    if rule.noalert:
        return False
    severity = rule.metadata.get('signature_severity', '')
    if rule.metadata.get('confidence') == 'low' or severity in ('informational', 'audit'):
        return False
    if profile == 'patch':
        return True
    if severity:
        return severity in (('critical', 'major', 'minor') if profile == 'dmz' else ('critical', 'major'))
    return rule.classtype in STRONG


def select(rules, profile, off=()):
    """ :return: ([rules of the profile], [rules they depend on: they set flowbits]) """
    off = set(off)
    chosen = [x for x in rules if x.sid not in off and in_profile(x, profile)]
    setters = {}
    for rule in rules:
        if rule.usable:
            for bit in rule.sets:
                setters.setdefault(bit, []).append(rule)
    have = set(x.sid for x in chosen)
    helpers = []
    todo = list(chosen)
    while todo:
        for bit in todo.pop().needs:
            for rule in setters.pop(bit, []):
                if rule.sid not in have:
                    have.add(rule.sid)
                    helpers.append(rule)
                    todo.append(rule)
    return chosen, helpers


def replace_home(token, home):
    """ put the networks in place of the variables for own networks; None when there are none (negated ones do not count) """
    result, found, stack, negated, i = '', False, [], False, 0
    while i < len(token):
        char = token[i]
        if char == '!':
            negated = True
            result += char
        elif char == '[':
            stack.append(negated or (stack[-1] if stack else False))
            negated = False
            result += char
        elif char == ']':
            stack.pop()
            result += char
        elif char == ',':
            negated = False
            result += char
        elif char == '$':
            name = re.match(r'\$([A-Z0-9_]+)', token[i:])
            if name is None:
                return None
            if name.group(1) in HOME_VARS and not negated and not (stack and stack[-1]):
                result += home
                found = True
            else:
                result += name.group(0)
            i += len(name.group(0))
            continue
        else:
            result += char
        i += 1
    return result if found else None


def scope(source, destination, home, whole):
    """ address pairs that limit a rule to the networks "home" """
    if whole:
        return [(source, destination)]
    src, dst = replace_home(source, home), replace_home(destination, home)
    if src and dst:
        # inside the own networks: attacker or victim belongs to the policy
        return [(src, destination), (source, dst)]
    if src or dst:
        return [(src or source, dst or destination)]
    result = []
    if source == 'any':
        result.append((home, destination))
    if destination == 'any':
        result.append((source, home))
    return result


def render(rule, group, home, whole, action, helper=False):
    options = re.sub(r'\bsid\s*:\s*\d+\s*;', 'sid:%d;', rule.options, count=1)
    if helper and not rule.noalert:
        options = re.sub(r'(msg\s*:\s*"(?:[^"\\]|\\.)*"\s*;)', lambda x: x.group(1) + ' flowbits:noalert;', options, count=1)
    result = []
    head = rule.head
    for i, (src, dst) in enumerate(scope(head[2], head[5], home, whole)):
        sid = BASE + (group * 2 + i) * SPAN + rule.sid
        text = '%s %s %s %s %s %s %s (%s)' % (action, head[1], src, head[3], head[4], dst, head[6], options)
        result.append(text.replace('sid:%d;', 'sid:%d;' % sid, 1))
    return result


def original_sid(sid):
    """ number of the original rule, None when it is not a copy """
    return (sid - BASE) % SPAN if BASE <= sid < BASE + (MAX_GROUPS * 2 + 2) * SPAN else None


# ---------------------------------------------------------------- networks

def subtract(networks, remove):
    result = [ipaddress.ip_network(x, strict=False) for x in networks]
    for other in (ipaddress.ip_network(x, strict=False) for x in remove):
        rest = []
        for net in result:
            if net.version != other.version or not net.overlaps(other):
                rest.append(net)
            elif other.subnet_of(net) and other != net:
                rest.extend(net.address_exclude(other))
        result = rest
    return result


def collapse(networks):
    result = []
    for version in (4, 6):
        result += [str(x) for x in ipaddress.collapse_addresses(x for x in networks if x.version == version)]
    return result


def plan(policies, resolver):
    """
    :return: ([{'key', 'home', 'whole', 'policies'}], {uuid: [warnings]}), one entry per
             different combination of profile, mode and switched off rules
    """
    groups, warnings = {}, {}
    claimed = []
    for item in policies:
        if not item['enabled'] or item['ips'] not in list(FILES) + ['patch']:
            continue
        notes = warnings.setdefault(item['uuid'], [])
        if item['users']:
            notes.append('intrusion prevention applies to the whole network of the policy, not to single users')
        if item['schedule']:
            notes.append('intrusion prevention ignores the schedule')
        nets = resolver.resolve(item['network'])
        if nets == []:
            nets = []
            for name in item['interfaces']:
                nets += resolver.resolve(name) or []
        if not nets:
            notes.append('network "%s" can not be translated, no intrusion prevention' % item['network'])
            continue
        exclude = []
        for value in item['ips_exclude']:
            exclude += resolver.resolve(value) or []
        own = subtract(nets, claimed + exclude)
        claimed += nets
        if not own:
            notes.append('earlier policies cover this network completely')
            continue
        key = (item['ips'], item['ips_mode'], tuple(sorted(item['ips_off'])))
        group = groups.setdefault(key, {'key': key, 'networks': [], 'policies': []})
        group['networks'] += own
        group['policies'].append(item['uuid'])
    result = []
    for key in sorted(groups):
        group = groups[key]
        group['networks'] = collapse(group['networks'])
        if len(group['networks']) > MAX_NETS or len(result) >= MAX_GROUPS:
            for uuid in group['policies']:
                warnings[uuid].append('too many networks or profiles, no intrusion prevention')
            continue
        group['home'] = '[%s]' % ','.join(group['networks'])
        result.append(group)
    return result, warnings


# ---------------------------------------------------------------- download

def source_url(filename=OPNSENSE_SOURCE):
    """ the archive for the Suricata version of this OPNsense """
    try:
        with open(filename) as handle:
            match = re.search(r'<location\s+url="(https://rules\.emergingthreats\.net/[A-Za-z0-9./_-]+\.tar\.gz)"', handle.read())
            return match.group(1) if match else URL
    except OSError:
        return URL


class Archive:
    def __init__(self, state_dir):
        self.base = os.path.join(state_dir, 'lists', 'ips')
        self.path = os.environ.get('BERGFRIED_ET_ARCHIVE') or os.path.join(self.base, 'emerging.rules.tar.gz')
        self.meta_file = os.path.join(self.base, 'emerging.json')

    def meta(self):
        try:
            with open(self.meta_file) as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return {}

    def available(self):
        return os.path.isfile(self.path)

    def version(self):
        stat = os.stat(self.path)
        return '%d-%d' % (stat.st_mtime_ns, stat.st_size)

    def refresh(self, now=None):
        """ at most once per 24 hours, after a failure again after an hour """
        if os.environ.get('BERGFRIED_ET_ARCHIVE'):
            return
        now = now or time.time()
        meta = self.meta()
        if meta.get('error') and now - meta.get('last_attempt', 0) < RETRY_AFTER_FAILURE:
            return
        if self.available() and now - meta.get('last_success', 0) < MIN_INTERVAL:
            return
        os.makedirs(self.base, exist_ok=True)
        meta['last_attempt'] = now
        request = urllib.request.Request(source_url(), headers={'User-Agent': USER_AGENT})
        if meta.get('last_modified') and self.available():
            request.add_header('If-Modified-Since', meta['last_modified'])
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                payload = response.read()
                if len(parse_archive(payload)) < 1000:
                    raise ValueError('archive holds no rules')
                tmp = self.path + '.tmp'
                with open(tmp, 'wb') as handle:
                    handle.write(payload)
                os.replace(tmp, self.path)
                meta.update(last_modified=response.headers.get('Last-Modified'), last_success=now, error=None)
                syslog.syslog(syslog.LOG_NOTICE, 'bergfried: rules of Emerging Threats Open updated')
        except urllib.error.HTTPError as exc:
            meta.update({'last_success': now, 'error': None} if exc.code == 304 else {'error': str(exc)})
        except Exception as exc:
            meta['error'] = str(exc)
        if meta.get('error'):
            syslog.syslog(syslog.LOG_ERR, 'bergfried: rules of Emerging Threats Open: %s' % meta['error'])
        with open(self.meta_file, 'w') as handle:
            json.dump(meta, handle)

    def rules(self):
        with open(self.path, 'rb') as handle:
            return parse_archive(handle.read())


# ----------------------------------------------------------------- compile

def ids_warnings(policy, item):
    ids = policy.get('ids', {})
    if not ids.get('enabled'):
        return ['Suricata is disabled (Services: Intrusion Detection), nothing is inspected']
    result = []
    if ids.get('mode') == 'pcap' and item['ips_mode'] == 'protect':
        result.append('Suricata runs in IDS mode (pcap): attacks are only reported, use IPS mode')
    elif ids.get('mode') == 'divert':
        result.append('Suricata runs in divert mode: traffic is only inspected with divert-to firewall rules')
    missing = [x for x in item['interfaces'] if x not in ids.get('interfaces', [])]
    if missing:
        result.append('Suricata does not inspect interface(s) %s' % ', '.join(missing))
    return result


def compile_ips(policy, resolver, state_dir, update=False, rules_file=None):
    """ :return: ({policy uuid: {'rules', 'blocking', 'warnings'}}, changed) """
    rules_file = rules_file or os.environ.get('BERGFRIED_IPS_RULES', RULES_FILE)
    state_file = os.path.join(state_dir, 'ips.json')
    items = policy.get('security', []) if policy['enabled'] else []
    groups, warnings = plan(items, resolver)
    if not groups:
        changed = os.path.isfile(rules_file)
        for filename in (rules_file, state_file):
            if os.path.isfile(filename):
                os.unlink(filename)
        return {k: {'rules': 0, 'blocking': 0, 'warnings': v} for k, v in warnings.items()}, changed
    archive = Archive(state_dir)
    if update or not archive.available():
        archive.refresh()
    by_uuid = {x['uuid']: x for x in items}
    if not archive.available():
        note = 'rules not downloaded yet (%s)' % (archive.meta().get('error') or 'retry later')
        return {k: {'rules': 0, 'blocking': 0, 'warnings': v + [note]} for k, v in warnings.items()}, False

    key = hashlib.sha256(json.dumps([archive.version(), 1, [[x['key'], x['home']] for x in groups]]).encode()).hexdigest()
    try:
        with open(state_file) as handle:
            state = json.load(handle)
    except (OSError, ValueError):
        state = {}
    changed = False
    if state.get('key') != key or not os.path.isfile(rules_file):
        rules = archive.rules()
        lines, counts = [], []
        for index, group in enumerate(groups):
            profile, mode, off = group['key']
            chosen, helpers = select(rules, profile, off)
            count = blocking = 0
            for rule in chosen:
                block = mode == 'protect' and blocks(rule, profile)
                text = render(rule, index, group['home'], False, 'drop' if block else 'alert')
                lines += text
                count += bool(text)
                blocking += bool(text) and block
            for rule in helpers:
                lines += render(rule, index, group['home'], False, 'alert', helper=True)
            counts.append([count, blocking])
        content = '# AUTO GENERATED by Bergfried from Emerging Threats Open, DO NOT EDIT\n' + '\n'.join(lines) + '\n'
        os.makedirs(os.path.dirname(rules_file), exist_ok=True)
        tmp = rules_file + '.tmp'
        with open(tmp, 'w') as handle:
            handle.write(content)
        os.replace(tmp, rules_file)
        changed = True
        state = {'key': key, 'counts': counts, 'groups': [
            {'networks': x['networks'], 'policies': x['policies']} for x in groups]}
        with open(state_file, 'w') as handle:
            json.dump(state, handle)
    result = {k: {'rules': 0, 'blocking': 0, 'warnings': v} for k, v in warnings.items()}
    for group, (count, blocking) in zip(groups, state['counts']):
        for uuid in group['policies']:
            result[uuid].update(rules=count, blocking=blocking)
            result[uuid]['warnings'] += ids_warnings(policy, by_uuid[uuid])
    return result, changed
