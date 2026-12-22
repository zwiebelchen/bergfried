#!/usr/bin/env python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Keeps earlier versions for bergfried-rollback, in a repository of their own.
    Downloads the newest versions of our plugins from the published site.

        keep-previous.py <address of the repository> <folder> [number]
"""
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

NAME = re.compile(r'^(os-[a-z-]+)-(\d+(?:\.\d+)*(?:_\d+)?)\.pkg$')


def version(text):
    return [int(x) for x in re.split(r'[._]', text)]


def chosen(files, current, number=3):
    """ files to keep: the newest versions of each plugin without the ones being built """
    packages = {}
    for name in files:
        match = NAME.match(name)
        if match and name not in current:
            packages.setdefault(match.group(1), []).append((version(match.group(2)), name))
    return sorted(x[1] for found in packages.values() for x in sorted(found, reverse=True)[:number])


def building(root):
    """ names of the packages of this run """
    result = set()
    for folder in os.listdir(os.path.join(root, 'security')):
        with open(os.path.join(root, 'security', folder, 'Makefile')) as handle:
            found = dict(re.findall(r'^PLUGIN_(NAME|VERSION)=\s*(\S+)', handle.read(), re.M))
        result.add('os-%s-%s.pkg' % (found['NAME'], found['VERSION']))
    return result


def main(argv):
    base, folder = argv[1].rstrip('/'), argv[2]
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
    os.makedirs(folder, exist_ok=True)
    try:
        with urllib.request.urlopen(base + '/index.html', timeout=60) as response:
            files = re.findall(r'<li>([^<]+)</li>', response.read().decode())
    except urllib.error.URLError as exc:
        print('::warning::no earlier versions: %s' % exc)
        return 0
    for name in chosen(files, building(root), int(argv[3]) if len(argv) > 3 else 3):
        data = None
        for place in ('repo', 'previous'):
            try:
                with urllib.request.urlopen('%s/%s/All/%s' % (base, place, urllib.parse.quote(name)), timeout=120) as response:
                    data = response.read()
                break
            except urllib.error.URLError as exc:
                error = exc
        if data is None:
            print('::warning::%s: %s' % (name, error))
            continue
        with open(os.path.join(folder, name), 'wb') as handle:
            handle.write(data)
        print('kept', name)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
