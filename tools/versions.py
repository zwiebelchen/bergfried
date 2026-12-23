#!/usr/bin/env python3
"""
One source for the versions: PLUGIN_VERSION in the Makefiles. Writes them into the readmes, both manuals
(title page and table of the packages) and docs/TESTS.md.

    versions.py           write
    versions.py --check   only say what is out of date (used by the tests, 1: something is)

A release: change PLUGIN_VERSION, run this, build the manuals.
"""
import glob
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')


def versions():
    result = {}
    for name in glob.glob(os.path.join(ROOT, 'security', '*', 'Makefile')):
        with open(name) as handle:
            found = dict(re.findall(r'^PLUGIN_(NAME|VERSION)=\s*(\S+)', handle.read(), re.M))
        result['os-' + found['NAME']] = found['VERSION']
    return result


def rules():
    """ :return: {file: [(pattern with the version as second group, package or None: named in the third group, how often at least)]} """
    readme = [(r'^(\| `security/\S+` \| `(?P<name>os-\S+)` \|.*\| )(\S+)( \|)$', None, 10)]
    manual = [(r'^((?P<name>os-\S+) & .* & )([\d.]+)(\\\\)$', None, 10), (r'(\\texttt\{os-bergfried\} )([\d.]+)( (?:und Erweiterungen|and extensions))', 'os-bergfried', 1)]
    return {'README.md': readme, 'README.en.md': readme, 'docs/handbuch/bergfried-handbuch.tex': manual, 'docs/handbuch/bergfried-manual.tex': manual,
            'docs/TESTS.md': [(r'(^Stand: .*?`os-bergfried` )([\d.]+)(;)', 'os-bergfried', 1)]}


def main(check):
    known, old = versions(), []
    for name, patterns in rules().items():
        with open(os.path.join(ROOT, name)) as handle:
            text = before = handle.read()
        for pattern, package, least in patterns:
            def new(match):
                key = package or match['name']
                if key not in known:
                    old.append('%s: there is no package %s' % (name, key))
                    return match[0]
                parts = re.split(r'(?<=& )[\d.]+(?=\\\\$)|(?<=\| )\S+(?= \|$)', match[0]) if package is None else [match[1], match[3]]
                return parts[0] + known[key] + parts[-1]
            text, count = re.subn(pattern, new, text, flags=re.M)
            if count < least:
                old.append('%s: no place for the version of %s' % (name, package or 'the packages'))
        if text != before:
            if check:
                old.append('%s names other versions than the Makefiles, run tools/versions.py' % name)
            else:
                with open(os.path.join(ROOT, name), 'w') as handle:
                    handle.write(text)
                print('changed: ' + name)
    print('\n'.join(old), file=sys.stderr, end='\n' if old else '')
    return 1 if old else 0


if __name__ == '__main__':
    sys.exit(main('--check' in sys.argv[1:]))
