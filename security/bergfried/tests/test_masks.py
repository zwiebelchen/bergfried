"""
OPNsense accepts a value only when the pattern of the field matches ALL of it, not merely somewhere.
"""
import glob
import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
MODELS = os.path.join(HERE, '..', '..', '*', 'src', 'opnsense', 'mvc', 'app', 'models', 'OPNsense', '*', '*.xml')
# as in OPNsense\Base\Validators\Regex
PHP = '''$in = json_decode(file_get_contents('php://stdin'), true); $out = [];
foreach ($in as [$pattern, $value]) { $out[] = (bool)preg_match($pattern, $value, $m) && $m[0] == $value; } echo json_encode($out);'''
GOOD = {
    'urls': ['block example.com/games', 'allow example.com/games/chess\nblock example.com/games', 'example.com/x\r\n\r\n# note\r\nblock *.example.org', 'block example.com/a\n',
             '\n'.join('block example.com/%d' % i for i in range(3000))],
    'entries': ['app:tiktok=block', 'app:a=allow,category:porn=block,dpi:ssh=reject,app:b=limit:5000:client,app:c=route:WAN_GW'],
    'own_lists': ['https://example.org/list.txt', 'https://example.org/a.txt\nhttps://example.org/b.txt\n'],
    'recipients': ['a@example.org', 'a@example.org,b@example.org'],
    'bypass_domains': ['example.org', '*.example.org,example.com'],
    'allowed': ['example.org,*.example.com'],
    'exceptions': ['942100', '942100 /search,920350'],
    'print': ['1:AAAAAAAA'],
    'users': ['group:Domain Users', 'user:anna@example.org'],
}
# the same name in another model
OTHER = {('Tls.xml', 'exceptions'): ['www.google.com=user:lars', 'www.google.com=group:Domain Users', 'a.example=device:aa:bb:cc:00:11:22', 'a.example=192.168.1.0/24', 'a.example=fd00::5']}
BAD = {'urls': ['block a b', 'block example.com/a\nblock "x"', 'deny example.com/a b'], 'entries': ['app:x', 'app:x=block,'], 'recipients': ['a@b,c']}


@pytest.mark.skipif(not shutil.which('php'), reason='PHP missing')
def test_whole_value():
    questions = []
    for filename in glob.glob(MODELS):
        for node in ET.parse(filename).iter():
            mask = node.findtext('Mask')
            if mask:
                questions += [(os.path.basename(filename), node.tag, mask, x, True) for x in OTHER.get((os.path.basename(filename), node.tag), GOOD.get(node.tag, []))]
                questions += [(os.path.basename(filename), node.tag, mask, x, False) for x in BAD.get(node.tag, [])]
    assert {'urls', 'entries', 'own_lists'} <= {x[1] for x in questions}
    answer = json.loads(subprocess.run(['php', '-r', PHP], input=json.dumps([x[2:4] for x in questions]), capture_output=True, text=True, check=True).stdout)
    assert [(x[0], x[1], x[3][:60]) for x, y in zip(questions, answer) if x[4] != y] == []
