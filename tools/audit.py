#!/usr/bin/env python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Known vulnerabilities in what Bergfried ships and what it uses, every day (workflow security):
      * nDPI, compiled into bergfried-dpid: OSV by commit
      * packages from our repository that are not ours (dnsdist, its libraries): VuXML of FreeBSD
      * packages of OPNsense that our plugins need, Python and PHP included, with everything they depend on: VuXML
    Rust and Go have their own tools in the same workflow. Our Python and PHP code uses nothing but the standard
    library and packages of the third group.

        audit.py commit                     nDPI, everywhere
        audit.py packages <file for later>  on FreeBSD, for the other two

    Ends with 1 when something is found that we have to update ourselves. The packages of OPNsense are only listed:
    their updates come from OPNsense.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OPNSENSE = 'https://pkg.opnsense.org/FreeBSD:15:amd64/26.7/latest/'
OURS = 'https://zwiebelchen.github.io/bergfried/sbom.json'


def fetch(url, data=None):
    with urllib.request.urlopen(urllib.request.Request(url, data), timeout=120) as answer:
        return answer.read()


def commit(ask=fetch):
    """ :return: [text] for nDPI """
    with open(os.path.join(HERE, 'ndpi.version')) as handle:
        version = handle.read().strip()
    found = json.loads(ask('https://api.osv.dev/v1/query', json.dumps({'commit': version}).encode())).get('vulns', [])
    return ['nDPI %s: %s %s' % (version[:12], x['id'], x.get('summary') or (x.get('details') or '')[:120]) for x in found]


def catalog(raw):
    """ :param raw: packagesite.yaml, one JSON object per line  :return: {name: (version, [dependencies])} """
    result = {}
    for line in raw.splitlines():
        if line.strip():
            item = json.loads(line)
            result[item['name']] = (item['version'], sorted(item.get('deps') or {}))
    return result


def needed():
    """ :return: packages that our plugins name, and OPNsense itself """
    names = {'opnsense'}
    for folder in os.listdir(os.path.join(HERE, '..', 'security')):
        try:
            with open(os.path.join(HERE, '..', 'security', folder, 'Makefile')) as handle:
                found = re.search(r'^PLUGIN_DEPENDS=[ \t]*(.*)', handle.read(), re.M)
        except OSError:
            continue
        names |= set(found.group(1).split()) if found else set()
    return {x for x in names if 'bergfried' not in x and x != 'os-geoblock'}


def closure(names, packages):
    """ :return: ({name: version} with all dependencies, names that are not there) """
    result, missing, todo = {}, set(), sorted(names)
    while todo:
        name = todo.pop()
        if name in result or name in missing:
            continue
        if name not in packages:
            missing.add(name)
            continue
        result[name] = packages[name][0]
        todo.extend(packages[name][1])
    return result, missing


def foreign(sbom):
    """ :return: {name: version} of what we publish and did not write """
    return {x['name']: x['version'] for x in sbom['components'] if x.get('bom-ref', '').startswith('pkg:')}


def audit(packages, run=subprocess.run):
    """ :return: [(package, text)] """
    result = []
    for name, version in sorted(packages.items()):
        done = run(['pkg', 'audit', '-q', '%s-%s' % (name, version)], capture_output=True, text=True)
        if done.returncode and done.stdout.strip():
            full = run(['pkg', 'audit', '%s-%s' % (name, version)], capture_output=True, text=True).stdout
            text = ', '.join(dict.fromkeys(re.findall(r'CVE: (\S+)', full))) or ' '.join(full.split())[:200]
            result.append(('%s-%s' % (name, version), text))
        elif done.returncode and done.stderr.strip():
            raise SystemExit('pkg audit: ' + done.stderr)
    return result


def packages_of_opnsense():
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, 'site.pkg'), 'wb') as handle:
            handle.write(fetch(OPNSENSE + 'packagesite.pkg'))
        return catalog(subprocess.run(['tar', '-xOf', os.path.join(folder, 'site.pkg'), 'packagesite.yaml'], capture_output=True, check=True).stdout.decode())


def table(title, found, count):
    lines = ['### %s' % title, '', '%d packages checked, %d with known vulnerabilities.' % (count, len(found)), '']
    return lines + (['| Package | Vulnerability |', '|---|---|'] + ['| %s | %s |' % x for x in found] + [''] if found else [])


def main(argv):
    if argv[1] == 'commit':
        found = commit()
        print('\n'.join(found) or 'nDPI: nothing known')
        return 1 if found else 0
    subprocess.run(['pkg', 'audit', '-F', '-q'], stdout=subprocess.DEVNULL)
    ours = foreign(json.loads(fetch(OURS)))
    theirs, missing = closure(needed(), packages_of_opnsense())
    # a check that checks nothing must not look like a good result
    if not ours or len(theirs) < 50 or 'os-squid' not in theirs or not any(x.startswith('python3') for x in theirs):
        raise SystemExit('lists of packages are incomplete: %d of ours, %d of OPNsense' % (len(ours), len(theirs)))
    if not audit({'curl': '7.70.0'}):
        raise SystemExit('pkg audit does not even know the vulnerabilities of an old curl')
    bad, known = audit(ours), audit(theirs)
    lines = table('Shipped with Bergfried', bad, len(ours)) + table('From OPNsense, updates come from there', known, len(theirs))
    if missing:
        lines.append('Not in the repository of OPNsense: %s' % ', '.join(sorted(missing)))
    print('\n'.join(lines))
    if len(argv) > 2:
        with open(argv[2], 'w') as handle:
            handle.write('\n'.join(lines) + '\n')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
