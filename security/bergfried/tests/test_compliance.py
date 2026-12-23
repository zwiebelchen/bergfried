"""
Report for an audit: facts only, and none that nobody knows
"""
import json

from test_compiler import render
from lib.compliance import Compliance
from lib.config import load_policy
from lib.events import EventStore, FIELDS
from lib.history import History

CONFIG = """<opnsense><system><hostname>fw</hostname><domain>example.com</domain></system><OPNsense>
<IDS><general><enabled>1</enabled><ips>1</ips><mode>%s</mode><interfaces>lan</interfaces></general></IDS>
<Bergfried><general><enabled>1</enabled></general><logging><retention>60</retention><syslog>1</syslog></logging>
<threat><enabled>1</enabled></threat><security><policy uuid="a"><enabled>1</enabled><sequence>1</sequence><name>All</name><interfaces>lan</interfaces><network>any</network>
<entries>app:tiktok=block</entries><ips>clients</ips><ips_mode>protect</ips_mode></policy></security></Bergfried>
<BergfriedTls><enabled>1</enabled></BergfriedTls></OPNsense></opnsense>"""


def test_report(tmp_path):
    now = 1.8e9
    state = tmp_path / 'state'
    state.mkdir()
    store = EventStore(str(state / 'events.db'))
    store.add([dict({x: None for x in FIELDS}, time=now - days * 86400, layer=layer, action=action, detail='x') for days, layer, action in (
        (1, 'dns', 'block'), (2, 'dns', 'block'), (2, 'ips', 'alert'), (3, 'health', 'alert'), (40, 'dns', 'block'))])
    store.close()
    (tmp_path / 'config.xml').write_text(CONFIG % 'netmap')

    def build(mode='netmap', days=30, health=None):
        policy = load_policy(render(tmp_path, CONFIG % mode))
        return Compliance(policy, str(state), health or {'checks': {'TLS inspection': {'failed': True}, 'Malware scan': {'failed': False}}}, days, now, History(str(state), str(tmp_path / 'config.xml'))).build()
    data = build()
    states = {x['id']: x['state'] for x in data['protections']}
    assert (states['policies'], states['ips'], states['threat'], states['log'], states['malware']) == ('on',) * 5
    assert states['tls'] == 'broken' and states['dlp'] == states['waf'] == states['sandbox'] == 'off'
    assert data['numbers'] == {'dns': {'block': 2}, 'ips': {'alert': 1}, 'health': {'alert': 1}} and len(data['failures']) == 1
    # Suricata only watches
    assert {x['id']: x['state'] for x in build('pcap')['protections']}['ips'] == 'partly'
    # not further back than the events are kept
    assert build(days=365)['days'] == 60 and build(days=365)['numbers']['dns'] == {'block': 3}
    json.dumps(data)
