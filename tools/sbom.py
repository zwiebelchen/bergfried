#!/usr/bin/env python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Software bill of materials (CycloneDX 1.5): our packages with their
    checksums and everything that is compiled into them or shipped with them.

        sbom.py [folder with packages] > sbom.json
"""
import glob
import hashlib
import json
import os
import re
import sys
import tomllib

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')


def read(name):
    with open(os.path.join(ROOT, name)) as handle:
        return handle.read()


def crates():
    """ compiled into bergfried-icapd """
    for item in tomllib.loads(read('security/bergfried-htmlfilter/contrib/Cargo.lock'))['package']:
        if 'source' not in item:
            continue
        yield {'type': 'library', 'name': item['name'], 'version': item['version'], 'bom-ref': 'crate:%(name)s@%(version)s' % item,
               'purl': 'pkg:cargo/%(name)s@%(version)s' % item, 'hashes': [{'alg': 'SHA-256', 'content': item['checksum']}]}


def modules():
    """ compiled into bergfried-wafd, go.sum has the checksums of the sources """
    sums = dict(((x.split()[0], x.split()[1]), x.split()[2]) for x in read('security/bergfried-waf/contrib/go.sum').splitlines() if x.strip())
    for name, version in re.findall(r'^\s+(\S+) (v\S+)', read('security/bergfried-waf/contrib/go.mod'), re.M):
        item = {'type': 'library', 'name': name, 'version': version, 'bom-ref': 'go:%s@%s' % (name, version), 'purl': 'pkg:golang/%s@%s' % (name, version)}
        if (name, version) in sums:
            item['properties'] = [{'name': 'go.sum', 'value': sums[name, version]}]
        yield item


def build(folder=None):
    components, dependencies = [], []
    parts = {'os-bergfried-htmlfilter': list(crates()), 'os-bergfried-waf': list(modules()), 'os-bergfried-dpi': [{
        'type': 'library', 'name': 'nDPI', 'version': read('tools/ndpi.version').strip(), 'bom-ref': 'ndpi',
        'purl': 'pkg:github/ntop/nDPI@%s' % read('tools/ndpi.version').strip(), 'licenses': [{'license': {'id': 'LGPL-3.0-only'}}]}]}
    for name in sorted(glob.glob(os.path.join(ROOT, 'security', '*', 'Makefile'))):
        text = read(name)
        found = dict(re.findall(r'^PLUGIN_(\w+)=[ \t]*(.*\S)', text, re.M))
        package = 'os-' + found['NAME']
        item = {'type': 'application', 'name': package, 'version': found['VERSION'], 'bom-ref': package,
                'description': found.get('COMMENT', ''), 'licenses': [{'license': {'id': 'BSD-2-Clause'}}],
                'purl': 'pkg:generic/%s@%s' % (package, found['VERSION'])}
        file = os.path.join(folder or '', '%s-%s.pkg' % (package, found['VERSION']))
        if folder and os.path.isfile(file):
            with open(file, 'rb') as handle:
                item['hashes'] = [{'alg': 'SHA-256', 'content': hashlib.sha256(handle.read()).hexdigest()}]
        components.append(item)
        components.extend(parts.get(package, []))
        dependencies.append({'ref': package, 'dependsOn': [x for x in found.get('DEPENDS', '').split() if x.startswith('os-')] +
                             [x['bom-ref'] for x in parts.get(package, [])]})
    known = {x['bom-ref'] for x in components}
    # plugins of OPNsense: installed from its own repository, only named here
    for name in sorted({x for d in dependencies for x in d['dependsOn']} - known):
        components.append({'type': 'application', 'name': name, 'bom-ref': name, 'scope': 'excluded', 'purl': 'pkg:generic/%s' % name})
    # dnsdist and libraries that OPNsense does not have
    for file in sorted(glob.glob(os.path.join(folder, '*.pkg'))) if folder else []:
        match = re.match(r'^(?!os-)(.+)-([^-]+)\.pkg$', os.path.basename(file))
        if match:
            with open(file, 'rb') as handle:
                components.append({'type': 'library', 'name': match.group(1), 'version': match.group(2), 'bom-ref': 'pkg:%s' % match.group(1),
                                   'hashes': [{'alg': 'SHA-256', 'content': hashlib.sha256(handle.read()).hexdigest()}]})
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
            'metadata': {'component': {'type': 'application', 'name': 'Bergfried', 'bom-ref': 'bergfried'}},
            'components': components, 'dependencies': dependencies}


if __name__ == '__main__':
    json.dump(build(sys.argv[1] if len(sys.argv) > 1 else None), sys.stdout, indent=1)
