""" the documentation names the versions that are built, in both languages """
import os
import re
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..')


def read(name):
    with open(os.path.join(ROOT, name)) as handle:
        return handle.read()


def test_versions():
    """ readmes, manuals (title page, too) and the test report name the versions of the Makefiles """
    done = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'versions.py'), '--check'], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


@pytest.mark.skipif(not shutil.which('pdftotext'), reason='pdftotext missing')
@pytest.mark.parametrize('name', ['bergfried-handbuch', 'bergfried-manual'])
def test_pdf_is_built(name):
    """ the version on the title page of the PDF is the one of the source """
    version = re.search(r'texttt\{os-bergfried\} ([\d.]+)', read('docs/handbuch/%s.tex' % name))[1]
    title = subprocess.run(['pdftotext', '-l', '1', os.path.join(ROOT, 'docs', 'handbuch', name + '.pdf'), '-'], capture_output=True, text=True).stdout
    assert 'os-bergfried %s ' % version in ' '.join(title.split()) + ' ', 'build the manual again'


@pytest.mark.parametrize('first,second,pattern', [
    ('README.md', 'README.en.md', r'^(#+) '),
    ('docs/handbuch/bergfried-handbuch.tex', 'docs/handbuch/bergfried-manual.tex', r'^\\((?:sub)*section|chapter|steckbrief)\b')])
def test_same_sections(first, second, pattern):
    """ what was added in one language is missing in the other """
    assert re.findall(pattern, read(first), re.M) == re.findall(pattern, read(second), re.M)


def test_api_description():
    """ docs/API.md is made from the code """
    done = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'api-doc.py'), '--check'], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
