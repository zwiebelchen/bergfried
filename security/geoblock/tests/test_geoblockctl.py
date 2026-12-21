import io, os, sys, tarfile, json, time, importlib.util, ipaddress
import shutil; W = os.path.abspath('work'); shutil.rmtree(W, ignore_errors=True); [os.makedirs(W+'/'+d) for d in ('db','log','bin','etc')]

open(W+'/bin/pfctl','w').write('#!/bin/sh\necho "pfctl $*" >> "$(dirname $0)/../pfctl.log"\ncase "$*" in *"-sT"*) echo "__geoblock_old"; echo "bogons";; esac\nexit 0\n')
os.chmod(W+'/bin/pfctl', 0o755)
open(W+'/etc/geoblock.conf','w').write("""[general]
enabled=1
source=ipdeny
update_interval=24
stats_enabled=1
stats_retention=30

[list:aaaa]
name=allow_dach
enabled=1
countries=DE,AT,CH
proto=IPv4,IPv6

[list:bbbb]
name=off
enabled=0
countries=CN
proto=IPv4
""")

os.environ.update(GEOBLOCK_CONFIG=W+'/etc/geoblock.conf', GEOBLOCK_DBDIR=W+'/db', GEOBLOCK_LOGDIR=W+'/log', GEOBLOCK_PFCTL=W+'/bin/pfctl')
spec = importlib.util.spec_from_file_location('g', os.path.dirname(os.path.abspath(__file__)) + '/../src/opnsense/scripts/OPNsense/GeoBlock/geoblockctl.py')
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
g.REQUEST_PAUSE = 0
# fake archives with 200 countries
def mk(proto):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as t:
        for i in range(200):
            cc = chr(65 + i // 26) + chr(65 + i % 26)
            if proto == 'IPv4':
                nets = ['%d.%d.0.0/16' % (20 + i // 200, i % 250), '%d.%d.1.0/24' % (20 + i // 200, i % 250)]
            else:
                nets = ['2a%02x:%x::/32' % (i % 256, i)]
            if cc == 'DE':
                nets += ['85.0.0.0/8'] if proto == 'IPv4' else ['2003::/19']
            if cc == 'CN':
                nets += ['77.239.124.0/24'] if proto == 'IPv4' else []
            data = ('\n'.join(nets) + '\n').encode()
            ti = tarfile.TarInfo('%s.zone' % cc.lower()); ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()
calls = []
def fake_fetch(url, lm=None):
    calls.append((url, lm))
    return 200, mk('IPv6' if 'ipv6' in url else 'IPv4'), 'Mon, 21 Dec 2026 10:00:00 GMT'
g.fetch = fake_fetch
s = g.Settings()
print('settings', s.source, s.update_interval, [l['name'] for l in s.lists])
r = g.cmd_update(s); print('update1', r, len(calls))
r = g.cmd_update(s); print('update2 (must skip)', r['message'], len(calls))
r = g.cmd_update(s, force=True); print('update3 force (must skip)', r['message'], len(calls))
# pretend last success 25h ago
st = json.load(open(W+'/db/update_state.json')); st['ipdeny']['last_success'] -= 25*3600; st['ipdeny']['last_attempt'] -= 25*3600
json.dump(st, open(W+'/db/update_state.json','w'))
def fetch304(url, lm=None):
    calls.append((url, lm)); return 304, None, lm
g.fetch = fetch304
r = g.cmd_update(s); print('update4 after 25h (304)', r, len(calls), calls[-1])
print('load', g.cmd_load(s))
print(open(W+'/pfctl.log').read())
print('table', open(W+'/db/tables/allow_dach.txt').read().split()[:6])
lk = g.Lookup('ipdeny')
for ip in ['85.1.2.3', '77.239.124.216', '192.168.1.1', '2003::1', '8.8.8.8']:
    print(ip, lk.country(ip))
# logs
lines = []
t0 = time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time()-120))
def l4(action, src, iface='vtnet0'):
    return '<134>1 %s+01:00 fw.local filterlog 123 - [meta sequenceId="1"] 96,,,abc,%s,match,%s,in,4,0x0,,64,0,0,DF,6,tcp,60,%s,203.0.113.5,51234,22,0,S,1,,64240,,mss' % (t0, iface, action, src)
def l6(action, src):
    return '<134>1 %s+01:00 fw.local filterlog 123 - [meta sequenceId="1"] 96,,,abc,vtnet0,match,%s,in,6,0x00,0x00000,64,tcp,6,40,%s,2001:db8::1,51234,22,0,S,1,,64240,,mss' % (t0, action, src)
lines += [l4('block', '77.239.124.216')]*5 + [l4('pass', '85.1.2.3')]*3 + [l4('block', '192.168.1.5')] + [l6('block','2003::5')]*2
lines += [l4('block', '8.8.8.8', 'igb1')]
fn = W+'/log/filter_%s.log' % time.strftime('%Y%m%d')
open(fn,'w').write('\n'.join(lines)+'\n')
print('collect', g.cmd_collect(s))
print('collect again', g.cmd_collect(s))
open(fn,'a').write(l4('block','77.239.124.1')+'\n'+l4('block','77.239')[:30])  # incomplete last line
print('collect append', g.cmd_collect(s))
print('stats', json.dumps(g.cmd_stats(24, [], 'all')))
print('stats vtnet0 block', json.dumps(g.cmd_stats(24, ['vtnet0'], 'block')['countries']))
print('status', json.dumps(g.cmd_status(s)))
