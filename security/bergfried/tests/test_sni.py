"""
Tests for the TLS/QUIC layer (Suricata rules on SNI).
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib.compiler import compile_policy  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from test_compiler import render  # noqa: E402

CONFIG = """
<opnsense>
<OPNsense>
  <IDS><general><enabled>1</enabled><mode>netmap</mode><interfaces>lan</interfaces></general></IDS>
  <Bergfried>
  <general><enabled>1</enabled><sni_layer>1</sni_layer><allowlist>ok.example.com</allowlist></general>
  <objects>
    <object uuid="eeeeeeee-0000-0000-0000-000000000001">
      <enabled>1</enabled><name>Video</name><domains>*.video.example,exact.example.org</domains>
    </object>
  </objects>
  <policies>
    <policy uuid="ffffffff-0000-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan,opt1</interfaces><ipprotocol>inet46</ipprotocol><network>10.1.0.0/16</network>
      <selectors>custom:eeeeeeee-0000-0000-0000-000000000001</selectors><description>No "video"; please</description>
    </policy>
  </policies>
  </Bergfried>
</OPNsense></opnsense>
"""


def compile_sni(tmp_path, xml=CONFIG):
    rules = tmp_path / 'bergfried.rules'
    os.environ['BERGFRIED_SURICATA_RULES'] = str(rules)
    try:
        status, _ = compile_policy(render(tmp_path, xml), str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
    finally:
        del os.environ['BERGFRIED_SURICATA_RULES']
    return status, rules


def test_rules(tmp_path):
    status, rules = compile_sni(tmp_path)
    lines = [x for x in rules.read_text().split('\n') if x and not x.startswith('#')]
    assert len(lines) == 6  # 1 allowed + 2 blocked domains, each for tls and quic
    assert lines[0].startswith('pass tls any any -> any any (msg:"Bergfried: allowed ok.example.com"; tls.sni; '
                               'content:"ok.example.com"; startswith; endswith; nocase;')
    assert ('drop tls [10.1.0.0/16] any -> any any (msg:"Bergfried: No \'video\', please *.video.example"; '
            'tls.sni; dotprefix; content:".video.example"; endswith; nocase;') in '\n'.join(lines)
    assert any(x.startswith('drop quic [10.1.0.0/16]') and 'quic.sni; content:"exact.example.org"' in x
               for x in lines)
    sids = [int(re.search(r'sid:(\d+);', x).group(1)) for x in lines]
    assert len(set(sids)) == len(sids) and all(3000000000 <= s < 4294967295 for s in sids)

    item = list(status['policies'].values())[0]
    assert item['layers'] == ['dns', 'sni']
    assert any('does not inspect interface(s) opt1' in w for w in item['warnings'])
    assert status['sni_changed'] is True


def test_stable_and_disable(tmp_path):
    _, rules = compile_sni(tmp_path)
    first = rules.read_text()
    status, _ = compile_sni(tmp_path)
    assert status['sni_changed'] is False and rules.read_text() == first   # stable sids
    status, _ = compile_sni(tmp_path, CONFIG.replace('<sni_layer>1</sni_layer>', '<sni_layer>0</sni_layer>'))
    assert status['sni_changed'] is True
    assert [x for x in rules.read_text().split('\n') if x and not x.startswith('#')] == []


def test_ids_disabled_warning(tmp_path):
    status, _ = compile_sni(tmp_path, CONFIG.replace('<enabled>1</enabled><mode>netmap</mode>',
                                                     '<enabled>0</enabled><mode>netmap</mode>'))
    item = list(status['policies'].values())[0]
    assert any('Suricata is disabled' in w for w in item['warnings'])


def test_suricata_accepts_rules(tmp_path):
    """ load the generated rules into a real Suricata when available (CI installs it) """
    import shutil
    import subprocess
    import pytest
    if shutil.which('suricata') is None:
        pytest.skip('suricata not installed')
    compile_sni(tmp_path)
    (tmp_path / 'suricata.yaml').write_text(
        '%%YAML 1.1\n---\nvars:\n  address-groups:\n    HOME_NET: "[10.0.0.0/8]"\n    EXTERNAL_NET: "any"\n'
        'default-rule-path: %s\nrule-files:\n  - bergfried.rules\napp-layer:\n  protocols:\n'
        '    tls:\n      enabled: yes\n    quic:\n      enabled: yes\n' % tmp_path)
    result = subprocess.run(['suricata', '-T', '-c', str(tmp_path / 'suricata.yaml'), '-l', str(tmp_path)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
