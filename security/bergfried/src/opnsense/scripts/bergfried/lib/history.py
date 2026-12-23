"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Versions of the settings of all Bergfried plugins. OPNsense keeps its own history,
    but only of the whole configuration: going back there also takes back interfaces,
    users and everything else that was changed since. Here only Bergfried goes back.

    "bergfried.py collect" looks every minute whether something was changed. Who did it
    comes from the configuration itself. history_restore.php puts a version back.
"""
import difflib
import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET

CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
KEEP = 200
SECRET = re.compile(r'(^|_)(key|secret|password|token|privkey|prv)$', re.I)
NAME = re.compile(r'^v\d{1,6}$')


def _tidy(node):
    """ blanks between the elements are no change, OPNsense writes them differently from time to time """
    for item in node.iter():
        if len(item) and not (item.text or '').strip():
            item.text = None
        item.tail = None
    return node


def lines(nodes):
    """ one line per setting, secrets only as a fingerprint that shows whether they changed """
    result = []

    def walk(node, path):
        name = node.findtext('name') or node.findtext('description') or node.get('uuid')
        path = path + [node.tag if node.get('uuid') is None else '"%s"' % name]
        if len(node):
            for child in node:
                walk(child, path)
        elif (node.text or '').strip():
            text = node.text.strip()
            if SECRET.search(node.tag):
                text = '(secret, %s)' % hashlib.sha256(('bergfried' + text).encode()).hexdigest()[:6]
            for line in text.splitlines():
                result.append('%s = %s' % (' / '.join(path), line.strip()[:300]))
    for name in sorted(nodes):
        walk(ET.fromstring(nodes[name]), [])
    return result


class History:
    def __init__(self, state_dir, config=None):
        self.base = os.path.join(state_dir, 'history')
        self.config = config or CONFIG

    def current(self):
        """ :return: ({node: XML}, who, when, what) """
        root = ET.parse(self.config).getroot()
        nodes = {x.tag: ET.tostring(_tidy(x), encoding='unicode') for x in root.find('./OPNsense') if x.tag.startswith('Bergfried')} if root.find('./OPNsense') is not None else {}
        revision = root.find('./revision')

        def get(name):
            return (revision.findtext(name) or '').strip() if revision is not None else ''
        try:
            when = float(get('time'))
        except ValueError:
            when = os.path.getmtime(self.config)
        return nodes, get('username')[:100], when, get('description')[:200]

    def file(self, version):
        if not NAME.match(version):
            raise ValueError('no such version')
        return os.path.join(self.base, version + '.json')

    def names(self):
        """ newest first """
        try:
            return sorted((x[:-5] for x in os.listdir(self.base) if NAME.match(x[:-5]) and x.endswith('.json')), key=lambda x: -int(x[1:]))
        except OSError:
            return []

    def load(self, version):
        try:
            with open(self.file(version)) as handle:
                return json.load(handle)
        except (OSError, ValueError):
            raise ValueError('no such version')

    def update(self):
        """ :return: name of the new version, None when nothing was changed """
        os.makedirs(self.base, mode=0o700, exist_ok=True)
        seen, stamp = os.path.join(self.base, 'seen'), str(os.stat(self.config).st_mtime_ns)
        try:
            with open(seen) as handle:
                if handle.read() == stamp:
                    return None
        except OSError:
            pass
        nodes, user, when, what = self.current()
        names = self.names()
        last = self.load(names[0]) if names else None
        name = None
        if nodes and (last is None or last['nodes'] != nodes):
            name = 'v%d' % (int(names[0][1:]) + 1 if names else 1)
            changed = len([x for x in difflib.ndiff(lines(last['nodes']), lines(nodes)) if x[0] in '+-']) if last else 0
            # with secrets, like the configuration of OPNsense itself: nobody but root may read it
            with os.fdopen(os.open(self.file(name) + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as handle:
                json.dump({'id': name, 'time': when, 'user': user, 'what': what, 'changed': changed, 'nodes': nodes}, handle)
            os.replace(self.file(name) + '.tmp', self.file(name))
            for old in names[KEEP - 1:]:
                os.unlink(self.file(old))
        with open(seen, 'w') as handle:
            handle.write(stamp)
        return name

    def list(self):
        result = []
        for name in self.names():
            try:
                result.append({k: v for k, v in self.load(name).items() if k != 'nodes'})
            except ValueError:
                continue
        return {'versions': result}

    def diff(self, before, after='now'):
        """ what changed between two versions """
        if before == 'before':
            # what a version has changed
            names = self.names()
            older = names[names.index(after) + 1:] if after in names else []
            old = self.load(older[0])['nodes'] if older else {}
        else:
            old = self.load(before)['nodes']
        new = self.current()[0] if after == 'now' else self.load(after)['nodes']
        return {'diff': [x for x in difflib.unified_diff(lines(old), lines(new), n=0, lineterm='') if not x.startswith(('@@', '---', '+++'))][:3000]}
