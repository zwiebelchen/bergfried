""" tools of the package repository """
import importlib.util
import os

TOOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'tools')


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), os.path.join(TOOLS, name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_earlier_versions():
    files = ['os-bergfried-0.%d.pkg' % x for x in (8, 9, 10, 31, 32, 33)] + ['os-bergfried-tls-0.9.pkg', 'dnsdist-2.0.pkg', '../x.pkg']
    assert load('keep-previous').chosen(files, {'os-bergfried-0.33.pkg'}, 2) == [
        'os-bergfried-0.31.pkg', 'os-bergfried-0.32.pkg', 'os-bergfried-tls-0.9.pkg']


def test_sbom():
    data = load('sbom').build()
    refs = [x['bom-ref'] for x in data['components']]
    assert len(refs) == len(set(refs)) and {'os-bergfried', 'os-bergfried-suite', 'ndpi', 'os-squid'} <= set(refs)
    assert any(x['name'] == 'adblock' and x['hashes'] for x in data['components'])
    for item in data['dependencies']:
        assert set(item['dependsOn']) <= set(refs), item['ref']
