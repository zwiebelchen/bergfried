"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    How long every part of the inspection takes for a new connection. Only with BERGFRIED_LATENCY=1, it is a measurement.
"""
import os
import statistics
import subprocess

import pytest

from test_htmlfilter import proxy  # noqa: F401

pytestmark = pytest.mark.skipif(not os.environ.get('BERGFRIED_LATENCY'), reason='a measurement, BERGFRIED_LATENCY=1')
COUNT = 25


@pytest.mark.parametrize('proxy', ['alone', 'chained', 'inspected', 'waiting'], indirect=True)
def test_latency(proxy):  # noqa: F811
    port = [x.split()[1].rsplit(':', 1)[1] for x in open(proxy.folder / 'squid.conf') if x.startswith('http_port')][0]
    origin = proxy.get.__closure__ and [c.cell_contents for c in proxy.get.__closure__ if isinstance(c.cell_contents, int)]
    origin = [x for x in origin if str(x) != port][0]
    for path in ('/fragment', '/page', '/page plain'):
        for label, more in (('direct', ['--noproxy', '*', '--resolve', 'news.example:%d:127.0.0.1' % origin]), ('proxy', ['-x', 'http://127.0.0.1:%s' % port])):
            hello, answer = [], []
            for _ in range(COUNT):
                dest = [] if 'plain' in path else ['-H', 'Sec-Fetch-Dest: document']
                out = subprocess.run(['curl', '-s', '-k', '-o', '/dev/null', '-w', '%{time_appconnect} %{time_starttransfer} %{time_total}'] + dest + more +
                                     ['https://news.example:%d%s' % (origin, path.split()[0])], capture_output=True, text=True).stdout.split()
                hello.append(float(out[0]) * 1000)
                answer.append((float(out[2]) - float(out[0])) * 1000)
            print('%-10s %-12s %-7s handshake %5.1f ms, request %5.1f ms (90 %%: %5.1f)' % (
                proxy.mode, path, label, statistics.median(hello), statistics.median(answer), sorted(answer)[COUNT * 9 // 10]))
