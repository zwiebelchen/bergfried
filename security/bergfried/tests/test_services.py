"""
Stopping a service that hangs: daemon(8) waits for its child, a restart has to end it all the same
"""
import glob
import os
import subprocess
import sys
import time

import pytest

SECURITY = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
SCRIPTS = sorted(glob.glob(os.path.join(SECURITY, '*', 'src', 'etc', 'rc.d', 'bergfried_*')))
# like daemon(8): passes the signal on and ends after its child
SUPERVISOR = """import signal, subprocess, sys
child = subprocess.Popen([sys.executable, '-c', sys.argv[1]])
signal.signal(signal.SIGTERM, lambda *x: child.terminate())
child.wait()"""


def alive(pid):
    try:
        return open('/proc/%d/stat' % pid).read().rsplit(')', 1)[1].split()[0] != 'Z'
    except OSError:
        return False


@pytest.mark.skipif(not os.path.isdir('/proc/self'), reason='needs /proc')
@pytest.mark.parametrize('script', SCRIPTS, ids=os.path.basename)
@pytest.mark.parametrize('hangs', [False, True])
def test_stop(script, hangs, tmp_path):
    text = open(script).read()
    assert text.count('. /etc/rc.subr') == 1 and text.count('load_rc_config') == 1
    (tmp_path / 'rc.subr').write_text('load_rc_config() { :; }\nrun_rc_command() { rc_pid=$TEST_PID; eval $stop_cmd; }\n')
    name = os.path.basename(script)
    text = text.replace('/etc/rc.subr', str(tmp_path / 'rc.subr')).replace('/var/run/${name}.pid', str(tmp_path / 'x.pid')).replace('/sbin/ipfw', 'echo')
    for patience in (10, 15, 45):
        text = text.replace('patience=%d\n' % patience, 'patience=2\n')
    (tmp_path / name).write_text(text)
    (tmp_path / 'x.pid').write_text('1')
    child = 'import signal, time; %s; open(%r, "w").write("x"); time.sleep(60)' % ('signal.signal(signal.SIGTERM, signal.SIG_IGN)' if hangs else 'pass', str(tmp_path / 'up'))
    supervisor = subprocess.Popen([sys.executable, '-c', SUPERVISOR, child])
    try:
        for _ in range(100):
            if (tmp_path / 'up').exists():
                break
            time.sleep(.1)
        number = int(subprocess.run(['pgrep', '-P', str(supervisor.pid)], capture_output=True, text=True).stdout)
        # somebody has to collect the ended supervisor, as init does
        script = subprocess.Popen(['sh', str(tmp_path / name), 'stop'], env=dict(os.environ, TEST_PID=str(supervisor.pid)), stdout=subprocess.PIPE, text=True)
        supervisor.wait(15)
        out = script.communicate(timeout=15)[0]
        time.sleep(.3)
        assert not alive(number) and not (tmp_path / 'x.pid').exists()
        assert ('hangs, killed' in out) == hangs, out
    finally:
        supervisor.kill()
