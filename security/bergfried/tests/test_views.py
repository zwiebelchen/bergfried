"""
Names that anybody in the network can choose (DNS requests, host names, server names) appear on the pages of the administrator.
OPNsense replaces < and > in every answer, quotation marks are left to the page.
"""
import glob
import os
import re

SECURITY = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
FILES = glob.glob(os.path.join(SECURITY, '*/src/opnsense/mvc/app/views/**/*.volt'), recursive=True) + glob.glob(os.path.join(SECURITY, '*/src/opnsense/www/js/**/*.js'), recursive=True)
# what stands in an attribute without esc(): numbers and words of the page itself
OWN = {'actionClass', 'id', 'i', 'x.id', 'k', 'app.key', 'p.ips', 'value', 'window.location.hash', 'Number', 'action', 'x', 'after', 'pages', 'parts',
       'icons', 'kind', 'keys.length', 'failed', 'first', 'chosen', 'have.policies.some', 'have.tls.enabled', 'open',
       # only decide between two words
       'x.passes', 'x.ok', 'x.blocked', 'x.status', 'e.action'}


def test_quotation_marks():
    count = 0
    for filename in FILES:
        for line in open(filename).read().splitlines():
            if re.search(r"const esc\w* = ", line):
                count += 1
                assert "replace(/\"/g, '&quot;')" in line and "replace(/'/g, '&#39;')" in line, (filename, line)
            assert not re.search(r"=\"' \+ \$\('<div/>'\)", line), (filename, line)
    assert count > 20


def test_attributes():
    for filename in FILES:
        for name in re.findall(r"[a-z-]+=\"' \+ \(?([A-Za-z.]+)", open(filename).read()):
            assert name.startswith('esc') or name in OWN, (os.path.basename(filename), name)
