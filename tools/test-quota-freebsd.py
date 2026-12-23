#!/usr/bin/env python3
"""
Data volume on a real FreeBSD with the real pf: client jail - firewall (host) - server jail.
lib/quota.py counts and blocks, the rules stay over a reload of the main rules.
"""
import atexit
import datetime
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'security', 'bergfried', 'src', 'opnsense', 'scripts', 'bergfried'))
from lib import quota  # noqa: E402

FAILED = []
MB = 1000000


def sh(command, check=False):
    done = subprocess.run(command, shell=True, capture_output=True, text=True, errors='replace', timeout=120)
    if check and done.returncode:
        sys.exit('%s: %s' % (command, done.stderr))
    return done.stdout.strip()


def result(what, good, detail=''):
    print('%s %s%s' % ('ok     ' if good else 'FAILED ', what, '' if good else ': %s' % (detail,)), flush=True)
    if not good:
        FAILED.append(what)


# also after an error, the servers would keep the terminal open
atexit.register(lambda: sh('pkill -f http.server'))
sh('kldload -n pf if_epair')
sh('sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1')
one, two = sh('ifconfig epair create', True)[:-1], sh('ifconfig epair create', True)[:-1]
folder = tempfile.mkdtemp()
os.chmod(folder, 0o755)
with open(folder + '/big', 'wb') as handle:
    handle.write(os.urandom(MB) * 5)
with open(folder + '/page', 'w') as handle:
    handle.write('hello')
# the server is on a public address, everything private is inside
for number, name, a, side, outside in ((1, 'qclient', one, '10.7.0', None), (2, 'qserver', two, '198.51.100', None)):
    v6 = 'fd07::' if number == 1 else '2001:db8:7::'
    sh('ifconfig %sa inet %s.1/24 up; ifconfig %sa inet6 %s1/64 no_dad' % (a, side, a, v6))
    sh('jail -c name=%s vnet persist vnet.interface=%sb' % (name, a), True)
    sh('jexec %s ifconfig %sb inet %s.2/24 up; jexec %s ifconfig %sb inet6 %s2/64 no_dad' % (name, a, side, name, a, v6))
    sh('jexec %s route -q add default %s.1; jexec %s route -q -6 add default %s1' % (name, side, name, v6))
subprocess.Popen(['jexec', 'qserver', 'python3', '-m', 'http.server', '8080', '--bind', '::', '--directory', folder], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.Popen(['jexec', 'qserver', 'python3', '-m', 'http.server', '8081', '--bind', '0.0.0.0', '--directory', folder], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
# a proxy of the firewall and a server in the own network
subprocess.Popen(['python3', '-m', 'http.server', '3128', '--bind', '127.0.0.1', '--directory', folder], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.Popen(['python3', '-m', 'http.server', '8082', '--bind', '10.7.0.1', '--directory', folder], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(3)


def main_rules():
    # "quick" like the rules of OPNsense: the anchor in front has to see the traffic all the same
    rules = 'rdr-anchor "bergfried_quota"\nrdr on %sa inet proto tcp from any to any port { 80, 81 } -> 127.0.0.1 port 3128\nanchor "bergfried_quota"\npass in quick on %sa all flags any\npass all\n' % (one, one)
    done = subprocess.run(['pfctl', '-q', '-f', '-'], input=rules, capture_output=True, text=True)
    if done.returncode:
        sys.exit(done.stderr)


def get(url):
    out = sh("jexec qclient timeout 15 fetch -T 5 -q -o - '%s' | wc -c" % url)
    return int(out or 0)


sh('pfctl -q -e')
main_rules()
known = {'10.7.0.2': {'mac': 'aa:00:00:00:00:02', 'name': 'tablet'}, 'fd07::2': {'mac': 'aa:00:00:00:00:02', 'name': 'tablet'}}
today = datetime.date(2026, 12, 23)


def run(limit=1000, action='block', enabled=True, speed=4000, times=()):
    quotas = [{'uuid': 'a', 'name': 'children', 'users': [], 'networks': ['10.7.0.0/24', 'fd07::/64'], 'exempt': [], 'limit': limit * MB, 'period': 'day', 'action': action, 'speed': speed}]
    item = quota.Quota({'enabled': enabled, 'quotas': quotas, 'times': list(times)}, folder, known, {}, lambda x: (set(), []), lambda x: [x], [], today=today)
    return item.run(), item


def used():
    rows = run()[1].status()['rows']
    return sum(rows[0]['day']) if rows else 0


run()
result('rules are loaded', quota.Pf().loaded(), sh('pfctl -a bergfried_quota -sr; pfctl -vsr'))
result('download over IPv4', get('http://198.51.100.2:8081/big') == 5 * MB)
result('counted', 5 * MB < used() < 6 * MB, (used(), sh('pfctl -a bergfried_quota -t usage -T show -v; pfctl -a bergfried_quota -vsr')))
result('download over IPv6', get('http://[2001:db8:7::2]:8080/big') == 5 * MB)
result('counted, too', 10 * MB < used() < 11.5 * MB, used())
get('http://10.7.0.1:8082/big')
result('own network does not count', used() < 11.5 * MB, used())
result('through the proxy of the firewall', get('http://198.51.100.2/big') == 5 * MB)
result('counts', 15 * MB < used() < 17 * MB, used())
main_rules()
result('rules and counters stay over a reload', quota.Pf().loaded() and get('http://198.51.100.2:8081/big') == 5 * MB and 20 * MB < used() < 23 * MB, used())

# a transfer is on its way when the limit is reached
slow = subprocess.Popen("jexec qclient python3 -c \"import socket,time\ns=socket.create_connection(('198.51.100.2',8081));s.sendall(b'GET /big HTTP/1.0\\r\\n\\r\\n');s.settimeout(3)\nn=0\ntry:\n  while True:\n    d=s.recv(20000)\n    if not d: break\n    n+=len(d);time.sleep(.05)\nexcept OSError: pass\nprint(n)\"",
                        shell=True, stdout=subprocess.PIPE, text=True)
time.sleep(1.5)
events = run(20)[0]
result('event', [x['action'] for x in events] == ['block'] and 'tablet' in events[0]['detail'], events)
result('open transfer is cut', int(slow.communicate(timeout=60)[0] or 0) < 5 * MB)
for what, url in (('IPv4', 'http://198.51.100.2:8081/page'), ('IPv6', 'http://[2001:db8:7::2]:8080/page'), ('proxy', 'http://198.51.100.2:81/page')):
    result('no internet any more, ' + what, get(url) == 0)
time.sleep(2)
PAGE = "jexec qclient timeout 15 fetch -T 5 -q -o - 'http://198.51.100.2/generate_204' 2>&1"
seen = sh(PAGE)
good = 'Data volume used up' in seen and 'children, 20 MB per day' in seen
result('a page says why', good, seen)
if not good:
    def attempt(name, rules, main):
        """ which rule sees the packets, and as what """
        with open('/tmp/anchor', 'w') as handle:
            handle.write('table <over> persist { 10.7.0.2 }\ntable <near> persist { 10.0.0.0/8, 127.0.0.0/8 }\n' + rules)
        with open('/tmp/main', 'w') as handle:
            handle.write(main)
        print('\n---- %s\n%s' % (name, sh('pfctl -q -F states; pfctl -q -a bergfried_quota -F all; pfctl -f /tmp/main 2>&1 | grep -v ALTQ; pfctl -a bergfried_quota -f /tmp/anchor 2>&1 | grep -v ALTQ; pfctl -sn; '
                                                '(timeout 7 tcpdump -nn -e -i pflog0 2>/dev/null & sleep 1; %s | grep -c "Data volume"; wait); pfctl -a bergfried_quota -vsr | grep -E "^[a-z]|Evalu"' % PAGE)), flush=True)
    sh('kldload -n pflog; ifconfig pflog0 create; ifconfig pflog0 up')
    rdr = 'rdr inet proto tcp from <over> to %s port 80 -> 127.0.0.1 port 8099\n'
    tail = 'pass in log quick inet proto tcp from <over> to 127.0.0.1 port 8099\nblock return in log quick from <over> to ! <near>\nblock return in log quick proto tcp from <over> to 127.0.0.1\n'
    with_proxy = 'rdr-anchor "bergfried_quota"\nrdr on %sa inet proto tcp from any to any port { 80, 81 } -> 127.0.0.1 port 3128\nanchor "bergfried_quota"\npass in log quick on %sa all flags any\npass all\n' % (one, one)
    alone = 'rdr-anchor "bergfried_quota"\nanchor "bergfried_quota"\npass in log quick on %sa all flags any\npass all\n' % one
    attempt('as it is', rdr % '! <near>' + tail, with_proxy)
    attempt('to any', rdr % 'any' + tail, with_proxy)
    attempt('without the proxy', rdr % '! <near>' + tail, alone)
    attempt('with the interface', (rdr % '! <near>').replace('rdr inet', 'rdr on %sa inet' % one) + tail, with_proxy)
    attempt('rdr pass', (rdr % '! <near>').replace('rdr', 'rdr pass') + tail, with_proxy)
    attempt('rdr pass, alone', (rdr % '! <near>').replace('rdr', 'rdr pass') + tail, alone)
    sys.exit(1)
result('own network still works', get('http://10.7.0.1:8082/page') == 5)
run(20, 'report')
result('only report: works again', get('http://198.51.100.2:8081/page') == 5)
for what, url in (('IPv4', 'http://198.51.100.2:8081/big'), ('IPv6', 'http://[2001:db8:7::2]:8080/big'), ('proxy', 'http://198.51.100.2/big')):
    run(20, 'slow')
    began = time.time()
    size = get(url)
    speed = size * 8 / 1e6 / (time.time() - began)
    result('slowed down to 4 Mbit/s, ' + what, 2 < speed < 5.5, '%.1f Mbit/s, %d bytes; %s' % (speed, size, sh('dnctl pipe show; pfctl -a bergfried_quota -vsr')))
sh('dnctl -f pipe flush')
run(20, 'slow')
began = time.time()
get('http://198.51.100.2:8081/big')
result('pipes come back', time.time() - began > 6, time.time() - began)
# time for an application: the server belongs to it, the proxy hides where a connection goes to
quota.Quota.cache = staticmethod(lambda: [])
quota.apptime.write(folder + '/learned.json', {'quota-t': {'198.51.100.2': 1, '2001:db8:7::2': 1}})
times = [{'uuid': 't', 'name': 'Videos', 'apps': ['app:x'], 'users': [], 'networks': ['10.7.0.0/24', 'fd07::/64'], 'exempt': [], 'limit': 3, 'period': 'day', 'action': 'block'}]
minutes = lambda item: next(y['used'] for x in item.status()['rows'] for y in x['quotas'] if y.get('unit') == 'min')  # noqa: E731
# the transfers of before are not about time
sh('pfctl -k 10.7.0.2; pfctl -k fd07::2')
item = run(times=times)[1]
result('no minute yet', minutes(item) == 0, minutes(item))
for number, (what, url) in enumerate((('IPv4', 'http://198.51.100.2:8081/big'), ('IPv6', 'http://[2001:db8:7::2]:8080/big'), ('proxy', 'http://198.51.100.2/big')), 1):
    get(url)
    found, item = run(times=times)
    result('a minute of the application, ' + what, minutes(item) == number, (minutes(item), sh('pfctl -vss')))
result('the time is over', len(found) == 1 and item.changed, found)
result('its server is blocked', get('http://198.51.100.2:8081/page') == 0 and get('http://[2001:db8:7::2]:8080/page') == 0)
result('everything else works', get('http://10.7.0.1:8082/page') == 5)
run(enabled=False)
result('switched off: nothing is left', not sh('pfctl -a bergfried_quota -sr') and get('http://198.51.100.2:8081/page') == 5, sh('pfctl -a bergfried_quota -sr'))
sh('pkill -f http.server; jail -r qclient; jail -r qserver; pfctl -q -d -F all; ifconfig %sa destroy; ifconfig %sa destroy' % (one, two))
sys.exit(1 if FAILED else 0)
