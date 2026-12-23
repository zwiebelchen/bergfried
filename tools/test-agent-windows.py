#!/usr/bin/env python3
"""
The agent for domain controllers on a real Windows Server with Windows PowerShell 5.1 (GitHub runner, administrator).

There is no domain here, so no Kerberos (4768, 4769); a sample of these events is translated by the same function. Real are: installation as a
scheduled task, reading the security log, logons over the network (4624), HTTPS with a self-signed certificate, going on after a firewall was away.
"""
import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

AGENT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'security', 'bergfried-identity', 'src', 'opnsense', 'data', 'bergfried', 'identity', 'bergfried-agent.ps1'))
FAILED, GOT, UP = [], [], [True]
# the shell of the runner is PowerShell 7, its modules do not work in Windows PowerShell
os.environ.pop('PSModulePath', None)


def result(what, good, detail=''):
    print('%s %s%s' % ('ok     ' if good else 'FAILED ', what, '' if good else ': %s' % (detail,)), flush=True)
    if not good:
        FAILED.append(what)


def shell(command, **more):
    done = subprocess.run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', command], capture_output=True, text=True, timeout=180, **more)
    return done.stdout + done.stderr


def until(question, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        if question():
            return True
        time.sleep(1)
    return False


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        if not UP[0]:
            self.send_response(503)
            self.end_headers()
            return
        GOT.append((self.path, self.headers['Authorization'], json.loads(data)))
        answer = b'{"status": "ok"}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


def events():
    return [y for x in GOT for y in x[2]['events']]


print(shell('$PSVersionTable.PSVersion.ToString(); (Get-CimInstance Win32_OperatingSystem).Caption').strip())
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'k.pem', '-out', 'c.pem', '-days', '2', '-subj', '/CN=firewall'], check=True, capture_output=True,
               env=dict(os.environ, MSYS_NO_PATHCONV='1'))
server = http.server.ThreadingHTTPServer(('0.0.0.0', 8443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('c.pem', 'k.pem')
server.socket = context.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    probe.connect(('192.0.2.1', 9))
    ADDRESS = probe.getsockname()[0]
PASSWORD = 'Aa1!' + os.urandom(5).hex()
print(shell("net user jürgen.müller '%s' /add; net user lisa '%s' /add; auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable" % (PASSWORD, PASSWORD)).strip())


def logon(user):
    # comes over the network, as from a client
    return shell("net use \\\\%s\\IPC$ /delete /y 2>$null; net use \\\\%s\\IPC$ '%s' /user:%s\\%s; net use \\\\%s\\IPC$ /delete /y" % (ADDRESS, ADDRESS, PASSWORD, os.environ['COMPUTERNAME'], user, ADDRESS))


install = '& "%s" -Install -Firewall https://127.0.0.1:8443 -ApiKey key -ApiSecret "se:cret+/=" ' % AGENT
text = shell(install)
result('an unknown certificate is refused', 'connection ok' not in text and not GOT, text[-600:])
text = shell(install + '-SkipCertificateCheck')
result('installation', 'installed, scheduled task' in text, text[-1500:])
result('says hello with key and secret', until(lambda: GOT) and GOT[0][0] == '/api/bergfried/identity/ingest' and GOT[0][1] == 'Basic a2V5OnNlOmNyZXQrLz0=' and isinstance(GOT[0][2]['events'], list), GOT[:1])
result('the secret is not readable in the file', 'cret+/=' not in open(r'C:\ProgramData\Bergfried\agent.json', encoding='utf-8-sig').read())
rights = shell(r'(Get-Acl C:\ProgramData\Bergfried).Access | ForEach-Object { $_.IdentityReference.Value }').split('\n')
result('only SYSTEM and administrators', len([x for x in rights if x.strip()]) == 2, rights)
text = logon('lisa')
result('a logon over the network', until(lambda: any(x['user'] == 'lisa' and x['ip'] == ADDRESS for x in events())), (text, events()[-5:], shell(r'Get-Content C:\ProgramData\Bergfried\agent.log -Tail 8')))
logon('jürgen.müller')
result('umlauts', until(lambda: any(x['user'] == 'jürgen.müller' for x in events())), events()[-5:])
result('no computers and no services', not [x for x in events() if x['user'].endswith('$') or x['ip'] in ('', '-', '127.0.0.1', '::1')], events())
count = len([x for x in events() if x['user'] == 'lisa'])
logon('lisa')
time.sleep(15)
result('the same again is not sent', len([x for x in events() if x['user'] == 'lisa']) == count, events()[-5:])
result('regular sign of life', until(lambda: len(GOT) > 1 and any(not x[2]['events'] for x in GOT[1:]), 90))
# the firewall is away, meanwhile somebody logs on and the server restarts the agent
UP[0] = False
shell('Stop-ScheduledTask -TaskName "Bergfried agent"')
print(shell("net user max '%s' /add" % PASSWORD).strip())
logon('max')
shell('Start-ScheduledTask -TaskName "Bergfried agent"')
time.sleep(20)
UP[0] = True
result('sent later when the firewall was away', until(lambda: any(x['user'] == 'max' for x in events())), shell(r'Get-Content C:\ProgramData\Bergfried\agent.log -Tail 8'))
SAMPLE = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System/><EventData><Data Name="TargetUserName">%s</Data><Data Name="TargetDomainName">%s</Data><Data Name="IpAddress">%s</Data><Data Name="Status">%s</Data></EventData></Event>'''
functions = open(AGENT, encoding='utf-8').read()
functions = '\n'.join(re.search(r'(?ms)^function %s\b.*?^}' % x, functions).group(0) for x in ('Get-EventField', 'Convert-LogonEvent'))
for number, sample, wanted in ((4768, ('eva', 'INTERN', '::ffff:10.0.0.5', '0x0'), 'eva INTERN 10.0.0.5'), (4769, ('eva@INTERN.EXAMPLE', 'INTERN.EXAMPLE', '10.0.0.5', '0x0'), 'eva INTERN.EXAMPLE 10.0.0.5'),
                               (4768, ('eva', 'INTERN', '10.0.0.5', '0x18'), 'none'), (4769, ('PC5$@INTERN.EXAMPLE', 'INTERN.EXAMPLE', '10.0.0.5', '0x0'), 'none')):
    script = functions + """
$r = New-Object PSObject -Property @{ Id = %d; TimeCreated = Get-Date; RecordId = 5 }
$r | Add-Member ScriptMethod ToXml { '%s' }
$l = Convert-LogonEvent $r
if ($null -eq $l) { 'none' } else { '{0} {1} {2}' -f $l.user, $l.domain, $l.ip }""" % (number, SAMPLE % sample)
    open('sample.ps1', 'w', encoding='utf-8-sig').write('Set-StrictMode -Version 2\n' + script)
    text = subprocess.run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'sample.ps1'], capture_output=True, text=True)
    result('event %d, %s' % (number, sample[0]), text.stdout.strip() == wanted, text.stdout + text.stderr)
text = shell('& "%s" -Uninstall; Get-ScheduledTask -TaskName "Bergfried agent" -ErrorAction SilentlyContinue' % AGENT)
result('removal', 'agent removed' in text and not os.path.exists(r'C:\ProgramData\Bergfried') and 'Ready' not in text and 'Running' not in text, text)
sys.exit(bool(FAILED))
