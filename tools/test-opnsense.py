"""
Bergfried on a real OPNsense: starts the official image in QEMU, installs the plugins from the published repository
like an administrator does, opens every page and runs the self test.

    test-opnsense.py <OPNsense nano image, unpacked>        needs qemu, pexpect and requests

Two network cards as on a small firewall: LAN 192.168.1.1 (this program talks to it) and WAN by DHCP.
"""
import json
import re
import subprocess
import sys
import time

import pexpect
import requests

requests.packages.urllib3.disable_warnings()
WEB = 'https://127.0.0.1:8443'
PAGES = ['', 'assistant', 'overview', 'report', 'events', 'central', 'tls', 'htmlfilter', 'dlp', 'waf', 'yara', 'misp', 'identity', 'dpi', 'encdns']
STATUS = ['service/status', 'service/overview', 'service/selftest', 'service/report', 'central/status', 'central/searchFirewall', 'htmlfilter/status', 'dlp/status',
          'dlp/searchRule', 'dlp/get', 'waf/status', 'waf/searchSite', 'waf/get', 'tls/status', 'identity/get', 'yara/status', 'misp/status', 'remote/status']
failed = []


def result(name, good, detail=''):
    print('%s  %s%s' % ('ok    ' if good else 'FAILED', name, ': ' + str(detail)[:600] if detail or not good else ''), flush=True)
    if not good:
        failed.append(name)


class Firewall:
    def __init__(self, image):
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', image, '-F', 'raw', '/tmp/opnsense.qcow2', '20G'], check=True)
        self.console = pexpect.spawn('qemu-system-x86_64', [
            '-enable-kvm', '-cpu', 'host', '-smp', '4', '-m', '8192', '-nographic', '-drive', 'file=/tmp/opnsense.qcow2,if=virtio',
            '-netdev', 'user,id=lan,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.100,hostfwd=tcp:127.0.0.1:8443-192.168.1.1:443',
            '-device', 'virtio-net-pci,netdev=lan', '-netdev', 'user,id=wan', '-device', 'virtio-net-pci,netdev=wan'],
            timeout=600, encoding='utf-8', codec_errors='replace')
        self.console.logfile_read = open('/tmp/console.log', 'w')
        self.web = requests.Session()
        self.web.verify = False
        # the redirect after the login has a body that is longer than announced
        self.web.headers['Connection'] = 'close'

    def login(self):
        self.console.expect('login: ')
        time.sleep(3)
        self.console.sendline('root')
        self.console.expect('assword:')
        self.console.sendline('opnsense')
        self.console.expect('Enter an option: ')
        self.console.sendline('8')
        self.console.expect(r'[#%] $')
        self.console.sendline('exec /bin/sh')
        self.console.sendline("stty -echo; PS1='READ''Y> '")
        self.console.expect('READY> ')

    def run(self, command, timeout=300):
        """ :return: (exit code, output) """
        self.console.sendline('%s; echo "RC""=$?="' % command)
        self.console.expect(r'RC=(\d+)=', timeout=timeout)
        # the shell repeats the command while it is typed
        output, code = self.console.before.split('echo "RC""=$?="')[-1], int(self.console.match.group(1))
        self.console.expect('READY> ')
        return code, output.replace('\r', '').strip()

    def get(self, path):
        try:
            return self.web.get(WEB + path, timeout=180)
        except requests.RequestException as exc:
            answer = requests.Response()
            answer.status_code, answer._content = 0, str(exc).encode()
            return answer

    def open_web(self):
        for _ in range(60):
            try:
                page = self.web.get(WEB + '/', timeout=10).text
                break
            except requests.RequestException:
                time.sleep(3)
        token = re.search(r'<input type="hidden" name="([^"]+)" value="([^"]+)"', page)
        answer = self.web.post(WEB + '/', data={token.group(1): token.group(2), 'usernamefld': 'root', 'passwordfld': 'opnsense', 'login': '1'}, timeout=60)
        return 'usernamefld' not in answer.text


def main(image):
    started = time.time()
    fw = Firewall(image)
    try:
        fw.login()
        print('%s, started in %d s' % (fw.run('opnsense-version; freebsd-version')[1].replace('\n', ', '), time.time() - started), flush=True)
        for _ in range(30):
            if fw.run('host -W 2 pkg.opnsense.org')[0] == 0:
                break
            time.sleep(4)
        result('internet', fw.run('fetch -qo /dev/null https://pkg.opnsense.org/')[0] == 0, fw.run('ifconfig vtnet1 | grep inet; df -h /')[1])
        fw.run('fetch -qo /usr/local/etc/ssl/bergfried.pub https://raw.githubusercontent.com/zwiebelchen/bergfried/main/keys/bergfried.pub')
        fw.run('printf \'bergfried: {\\n url: "https://zwiebelchen.github.io/bergfried/repo",\\n signature_type: "pubkey",\\n pubkey: '
               '"/usr/local/etc/ssl/bergfried.pub",\\n enabled: yes\\n}\\n\' > /usr/local/etc/pkg/repos/bergfried.conf')
        code, text = fw.run('pkg update -f 2>&1 | tail -5; pkg upgrade -y > /tmp/upgrade.log 2>&1; tail -3 /tmp/upgrade.log', 1800)
        print(text, flush=True)
        code, text = fw.run('pkg install -y os-bergfried-suite > /tmp/install.log 2>&1; R=$?; tail -15 /tmp/install.log; (exit $R)', 1800)
        result('installation of os-bergfried-suite', code == 0, text[-800:])
        print(fw.run('pkg info | grep -e bergfried -e geoblock -e "^opnsense-26"')[1], flush=True)
        result('web login', fw.open_web())
        fw.run('rm -f /tmp/PHP_errors.log /var/lib/php/tmp/PHP_errors.log')
        for page in PAGES:
            answer = fw.get('/ui/bergfried/' + page)
            result('page /ui/bergfried/' + page, answer.status_code == 200 and 'id="navigation"' in answer.text and 'usernamefld' not in answer.text, answer.status_code)
        result('page /ui/geoblock', fw.get('/ui/geoblock').status_code == 200)
        for name in STATUS:
            answer = fw.get('/api/bergfried/' + name)
            try:
                data = answer.json()
            except ValueError:
                data = None
            result('api ' + name, answer.status_code == 200 and data is not None and 'errorMessage' not in data, '%d %s' % (answer.status_code, answer.text[:160]))
        code, text = fw.run('configctl bergfried selftest')
        try:
            for item in json.loads(text[text.index('['):]):
                print('        self test, %s: %s, %s' % (item['name'], item['status'], item['detail']), flush=True)
        except ValueError:
            result('self test', False, text)
        errors = fw.run('cat /tmp/PHP_errors.log /var/lib/php/tmp/PHP_errors.log 2>/dev/null | grep -v "^$" | sort | uniq -c | tail -20')[1]
        result('no errors of PHP', not errors, errors)
        errors = fw.run('grep -h -i -e traceback -e "bergfried.*error" -e "error.*bergfried" /var/log/configd/latest.log /var/log/system/latest.log | cut -c1-300 | tail -20')[1]
        result('no errors in the log', not errors, errors)
    finally:
        fw.console.terminate(True)
    print('%d s, %s' % (time.time() - started, 'FAILED: ' + ', '.join(failed) if failed else 'everything works'))
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
