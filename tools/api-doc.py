#!/usr/bin/env python3
"""
Writes docs/API.md from the controllers of all plugins, so the description can not be older than the code.

    python3 tools/api-doc.py           writes the file
    python3 tools/api-doc.py --check   is it up to date? (tests/test_docs.py asks the same)
"""
import glob
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
TARGET = os.path.join(ROOT, 'docs', 'API.md')
HEAD = """# API

Written by `tools/api-doc.py` from the code, do not edit.

Everything the pages do is also possible for scripts. Create a user of its own at *System ▸ Access ▸ Users* with only the
privileges it needs, and an API key for it. Key and secret are sent like user name and password:

```sh
curl -u "$KEY:$SECRET" https://firewall.example.com/api/bergfried/service/status
curl -u "$KEY:$SECRET" -H 'Content-Type: application/json' -d '{"current":1,"rowCount":50,"hours":24,"layer":"ips"}' \\
     https://firewall.example.com/api/bergfried/events/search
```

* **GET** reads, **POST** changes something. A call that needs POST answers `failed` to GET.
* `get` returns the settings as a tree, `set` takes the same tree, also only a part of it: `{"dlp": {"enabled": "1"}}`.
  Settings are only saved by that. They are used after `reconfigure` (below `service` for the policies).
* `search...`, `add...`, `get...`, `set...`, `del...` and `toggle...` manage the entries of a list. New entries get a UUID.
* Every change is a version, see *Firewall ▸ Bergfried ▸ Versions*.

Privileges that are meant for one task only: *managed by a central firewall*, *domain controller agent (report logons only)*,
*Vulnerabilities: scanner sends reports*.
"""
INHERITED = {'ApiMutableModelControllerBase': [('get', 'GET', '', 'the settings'), ('set', 'POST', '', 'change settings')]}
# base functions of OPNsense that the names of our functions repeat
KINDS = (('search', 'list'), ('add', 'new entry'), ('get', 'one entry, without UUID an empty one with the defaults'), ('set', 'change an entry'), ('del', 'delete an entry'), ('toggle', 'switch an entry on or off'))


COMMON = {'get': 'the settings', 'set': 'change settings', 'status': 'state of this part, with problems and what they mean', 'reconfigure': 'use the settings that were saved', 'run': 'start it now', 'test': 'test the connection with the settings that were saved',
          'list': 'everything that is known', 'check': 'only check, change nothing', 'import': 'take over what was sent', 'confirm': 'confirm what was taken over', 'export': 'the same as a CSV file', 'toggle': 'switch an entry on or off',
          'diff': 'what changed, one line per setting', 'report': 'the facts for this period', 'approve': 'approve a device; field `mac`', 'revoke': 'take the approval back; field `mac`', 'quarantine': 'devices that are isolated',
          'restore': 'go back to this version', 'selftest': 'try whether the protections work', 'stats': 'statistics', 'flush': 'empty the table',
          'sessions': 'who is logged on where', 'grouplist': 'groups of the directories', 'cainfo': 'the certificate authority of the TLS inspection', 'ca': 'its certificate as a file', 'lookup': 'which country and list an address belongs to'}


def snake(name):
    return re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', name).lower()


def text_of(comment):
    lines = [re.sub(r'^\s*\*? ?', '', x).strip() for x in comment.split('\n')]
    return ' '.join(x for x in lines if x and not x.startswith('@'))


def functions(code):
    """ [(name, method, parameters, description)] """
    result = []
    for match in re.finditer(r'(?:/\*\*((?:(?!\*/).)*)\*/\s*)?public function (\w+)Action\(([^)]*)\)\s*\{(.*?)\n    \}', code, re.S):
        comment, name, parameters, body = match.groups()
        parameters = ''.join('/{%s}' % x for x in re.findall(r'\$(\w+)', parameters))
        about = text_of(comment or '')
        base = re.search(r'\$this->(search|add|get|set|del|toggle)Base\(', body)
        if not about and base:
            about = dict(KINDS)[base.group(1)]
        about = about or COMMON.get(name.lower(), '')
        post = 'isPost()' in body or '$this->data()' in body or base and base.group(1) in ('add', 'set', 'del', 'toggle')
        # data that comes with the request
        fields = sorted(set(re.findall(r"getPost\('(\w+)'", body)))
        if fields:
            about += ('; ' if about else '') + 'fields: ' + ', '.join('`%s`' % x for x in fields)
        result.append((snake(name) if '_' not in name and name != name.lower() else name, 'POST' if post else 'GET', parameters, about))
    return result


def build():
    parts = [HEAD]
    for plugin in sorted(glob.glob(os.path.join(ROOT, 'security', '*'))):
        for filename in sorted(glob.glob(os.path.join(plugin, 'src/opnsense/mvc/app/controllers/OPNsense/*/Api/*Controller.php'))):
            code = open(filename).read()
            module = filename.split('/')[-3].lower()
            name = snake(os.path.basename(filename)[:-len('Controller.php')])
            about = re.search(r'/\*\*((?:(?!\*/).)*)\*/\s*class ', code, re.S)
            base = re.search(r'class \w+ extends (\w+)', code)
            rows = functions(code)
            known = {x[0] for x in rows}
            rows = [x for x in INHERITED.get(base.group(1) if base else '', []) if x[0] not in known] + rows
            parts.append('## /api/%s/%s\n\n%s Plugin `os-%s`.\n\n| Call | Method | |\n|---|---|---|\n%s\n' % (
                module, name, (text_of(about.group(1)).rstrip('.') + '.') if about else '', os.path.basename(plugin),
                '\n'.join('| `%s%s` | %s | %s |' % (x[0], x[2], x[1], x[3].replace('|', '\\|')) for x in rows)))
    return '\n'.join(parts)


if __name__ == '__main__':
    text = build()
    if '--check' in sys.argv:
        sys.exit(0 if os.path.exists(TARGET) and open(TARGET).read() == text else 'docs/API.md is not up to date: python3 tools/api-doc.py')
    with open(TARGET, 'w') as handle:
        handle.write(text)
