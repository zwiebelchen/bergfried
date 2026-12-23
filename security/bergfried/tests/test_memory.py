""" Who needs the memory? """
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'scripts', 'bergfried'))

from lib import memory  # noqa: E402
from lib.selftest import SelfTest  # noqa: E402

OUTPUT = """  11 1048576 /usr/local/bin/suricata -D --netmap --pidfile /var/run/suricata.pid -c /usr/local/etc/suricata/suricata.yaml
  12  614400 /usr/local/bin/suricata -D -c /var/db/bergfried/inspection/suricata.yaml --netmap --pidfile /var/run/bergfried_inspection.pid
  13   81920 /usr/local/sbin/bergfried-icapd -c /var/db/bergfried-htmlfilter/icapd.json
  14   51200 (squid-1) -f /usr/local/etc/squid/squid.conf (squid)
  15   51200 /usr/local/sbin/squid -f /usr/local/etc/squid/squid.conf
  16    1000 /usr/sbin/cron -s
broken
"""


def test_usage():
    result = memory.usage(True, lambda x: '4240924672\n' if 'hw.physmem' in x else OUTPUT)
    assert result['total'] == 4044
    assert [(x['name'].split(' (')[0], x['mb']) for x in result['services']] == [
        ('Suricata of OPNsense', 1024), ('Suricata for decrypted traffic', 600), ('Squid', 100), ('HTML filter and data loss prevention', 80)]
    assert 'can be switched off' in result['services'][0]['advice']
    assert memory.usage(False, lambda x: OUTPUT)['services'][0]['advice'] == memory.MATCHER
    assert memory.usage(False, lambda x: '') == {'total': 0, 'services': []}


def _ips(enabled, first, tmp_path):
    def run(args):
        return '1' if args[:2] == ['/bin/pgrep', '-x'] or first and '/var/run/suricata.pid' in args else ''
    test = SelfTest({'ids': {'enabled': enabled}, 'sni_layer': False, 'extensions': {}}, str(tmp_path), runner=run)
    test.check_ips({'ips': {'p': {'rules': 5, 'warnings': []}}})
    return test.results[0]['status']


def test_the_second_suricata_does_not_hide_the_first(tmp_path):
    """ both have the same name """
    assert (_ips(True, True, tmp_path), _ips(True, False, tmp_path), _ips(False, False, tmp_path)) == ('ok', 'fail', 'warn')


def test_ps_of_freebsd():
    """ -o "pid=,rss=" would print one column with the heading ",rss=" """
    assert all(',' not in x for x in memory.PS) and memory.PS.count('-o') == 3
    assert len(memory.usage()['services']) > 0 or not os.path.exists('/bin/ps')
