""" the documentation names the versions that are built, in both languages """
import glob
import os
import re

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..')


def read(name):
    with open(os.path.join(ROOT, name)) as handle:
        return handle.read()


def versions():
    result = {}
    for name in glob.glob(os.path.join(ROOT, 'security', '*', 'Makefile')):
        found = dict(re.findall(r'^PLUGIN_(NAME|VERSION)=\s*(\S+)', read(name), re.M))
        result['os-' + found['NAME']] = found['VERSION']
    return result


@pytest.mark.parametrize('name', ['README.md', 'README.en.md'])
def test_versions_in_readme(name):
    assert dict(re.findall(r'^\| `security/\S+` \| `(os-\S+)` \|.*\| (\S+) \|$', read(name), re.M)) == versions()


@pytest.mark.parametrize('name', ['bergfried-handbuch', 'bergfried-manual'])
def test_versions_in_manual(name):
    assert dict(re.findall(r'^(os-\S+) & .* & ([\d.]+)\\\\$', read('docs/handbuch/%s.tex' % name), re.M)) == versions()


@pytest.mark.parametrize('first,second,pattern', [
    ('README.md', 'README.en.md', r'^(#+) '),
    ('docs/handbuch/bergfried-handbuch.tex', 'docs/handbuch/bergfried-manual.tex', r'^\\((?:sub)*section|chapter|steckbrief)\b')])
def test_same_sections(first, second, pattern):
    """ what was added in one language is missing in the other """
    assert re.findall(pattern, read(first), re.M) == re.findall(pattern, read(second), re.M)


def test_api_description():
    """ docs/API.md is made from the code """
    import subprocess
    import sys
    done = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'api-doc.py'), '--check'], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
