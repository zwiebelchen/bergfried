#!/usr/bin/env python3
"""
Measures what a firewall between two computers does to the traffic. Needs only Python 3.8 and, on the server, openssl.

    On a computer on one side:    python3 benchmark.py serve
    On a computer on the other:   python3 benchmark.py run 192.0.2.10 --label "without protection"
                                  python3 benchmark.py run 192.0.2.10 --label "IPS"
                                  python3 benchmark.py compare

"run" measures downloads, uploads, new connections per second and the time per request (half of the requests are
faster than p50, 1 of 100 is slower than p99). Every run is added to benchmark.json, "compare" shows them side by side.
First measure without the firewall in between or with everything off: that is what the two computers can do at best.

Ports: 8080 (HTTP), 8443 (HTTPS). TLS inspection only decrypts port 443, and the web proxy refuses the certificate that
"serve" makes itself: use --https-port 443 on both sides and enter the address of the server at System: Trust, or measure
with a certificate the firewall trusts (--cert, --key).
"""
import argparse
import http.client
import http.server
import json
import multiprocessing
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time

BLOCK = os.urandom(1 << 20)
FILE = 'benchmark.json'


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def reply(self, size):
        self.send_response(200)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(size))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()

    def do_GET(self):
        """ /1000 is an answer of 1000 bytes """
        try:
            size = min(int(self.path.split('?')[0].strip('/') or 0), 1 << 40)
        except ValueError:
            return self.send_error(404)
        self.reply(size)
        try:
            while size > 0:
                self.wfile.write(BLOCK[:size])
                size -= len(BLOCK)
        except OSError:
            self.close_connection = True

    def do_POST(self):
        left = int(self.headers.get('Content-Length') or 0)
        while left > 0:
            got = self.rfile.read(min(left, 1 << 20))
            if not got:
                return
            left -= len(got)
        self.reply(0)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 1024

    def handle_error(self, request, address):
        pass


def serve(args):
    listeners = [(args.http_port, None)]
    with tempfile.TemporaryDirectory() as folder:
        cert, key = args.cert, args.key
        if not cert:
            cert, key = os.path.join(folder, 'c.pem'), os.path.join(folder, 'k.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '30',
                            '-subj', '/CN=benchmark'], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        listeners.append((args.https_port, context))
        for port, tls in listeners:
            server = Server(('', port), Handler)
            if tls:
                server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
            # several processes accept from the same socket, one is limited to one core
            for _ in range(max(1, (os.cpu_count() or 2) // 2) if hasattr(os, 'fork') else 1):
                if hasattr(os, 'fork'):
                    multiprocessing.get_context('fork').Process(target=server.serve_forever, daemon=True).start()
                else:
                    threading.Thread(target=server.serve_forever, daemon=True).start()
        print('waiting on port %d (HTTP) and %d (HTTPS), end with Ctrl+C' % (args.http_port, args.https_port), flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


def connect(target):
    host, port, tls = target
    if not tls:
        return http.client.HTTPConnection(host, port, timeout=30)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return http.client.HTTPSConnection(host, port, timeout=30, context=context)


def worker(kind, target, seconds, start, queue):
    """ :return: through the queue (bytes, [seconds per request], errors) """
    total, times, errors = 0, [], 0
    start.wait()
    end = time.monotonic() + seconds
    connection = None
    while time.monotonic() < end:
        began = time.monotonic()
        try:
            if kind == 'connections':
                connection = connect(target)
            elif connection is None:
                connection = connect(target)
            if kind == 'upload':
                connection.request('POST', '/', BLOCK * 8, {'Content-Type': 'application/octet-stream'})
                answer = connection.getresponse()
                answer.read()
                good = answer.status == 200
                total += len(BLOCK) * 8 if good else 0
            else:
                connection.request('GET', '/%d' % (1 << 28 if kind == 'download' else 1000))
                answer = connection.getresponse()
                good = answer.status == 200
                while True:
                    got = len(answer.read(1 << 20))
                    total += got
                    if not got or (kind == 'download' and time.monotonic() > end):
                        break
                if kind == 'download' and time.monotonic() > end:
                    connection.close()
            if good:
                times.append(time.monotonic() - began)
            else:
                errors += 1
            if kind == 'connections':
                connection.close()
        except (OSError, http.client.HTTPException):
            errors += 1
            connection = None
            time.sleep(0.05)
    queue.put((total, times, errors))


def measure(kind, target, workers, seconds):
    context = multiprocessing.get_context('spawn')
    start, queue = context.Event(), context.Queue()
    processes = [context.Process(target=worker, args=(kind, target, seconds, start, queue)) for _ in range(workers)]
    for x in processes:
        x.start()
    time.sleep(1)
    start.set()
    results = [queue.get(timeout=seconds + 120) for _ in processes]
    for x in processes:
        x.join()
    times = sorted(t for x in results for t in x[1])

    def part(p):
        return round(times[min(len(times) - 1, int(len(times) * p))] * 1000, 2) if times else None
    return {'mbit': round(sum(x[0] for x in results) * 8 / seconds / 1e6), 'per_second': round(len(times) / seconds, 1),
            'p50': part(0.5), 'p95': part(0.95), 'p99': part(0.99), 'errors': sum(x[2] for x in results)}


def run(args):
    result = {'label': args.label, 'time': time.strftime('%Y-%m-%d %H:%M'), 'workers': args.workers, 'seconds': args.seconds}
    for name, port, tls in (('http', args.http_port, False), ('https', args.https_port, True)):
        target = (args.server, port, tls)
        try:
            connection = connect(target)
            connection.request('GET', '/10')
            if connection.getresponse().status != 200:
                raise OSError('unexpected answer')
        except (OSError, http.client.HTTPException) as exc:
            print('%s: not reachable (%s)' % (name, exc))
            continue
        for kind, workers in (('download', args.workers), ('upload', args.workers), ('connections', args.workers), ('requests', 1)):
            result['%s_%s' % (name, kind)] = measure(kind, target, workers, args.seconds)
            print('%-6s %-12s %s' % (name, kind, result['%s_%s' % (name, kind)]), flush=True)
    data = load()
    data.append(result)
    with open(FILE, 'w') as handle:
        json.dump(data, handle, indent=1)
    return 0 if len(result) > 4 else 1


def load():
    try:
        with open(FILE) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return []


ROWS = (('download, Mbit/s', 'download', 'mbit'), ('upload, Mbit/s', 'upload', 'mbit'), ('new connections per second', 'connections', 'per_second'),
        ('new connection p50, ms', 'connections', 'p50'), ('new connection p99, ms', 'connections', 'p99'),
        ('request p50, ms', 'requests', 'p50'), ('request p95, ms', 'requests', 'p95'), ('request p99, ms', 'requests', 'p99'), ('errors', None, None))


def compare(args=None):
    """ a table in Markdown """
    data = load()
    print('| | ' + ' | '.join(x['label'] for x in data) + ' |\n|---|' + '---:|' * len(data))
    for name in ('http', 'https'):
        for title, kind, value in ROWS:
            cells = [sum(v['errors'] for k, v in x.items() if k.startswith(name + '_')) if kind is None else (x.get('%s_%s' % (name, kind)) or {}).get(value) for x in data]
            print('| %s %s | %s |' % (name.upper(), title, ' | '.join('–' if x is None else str(x) for x in cells)))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('serve', 'run'):
        part = commands.add_parser(name)
        part.add_argument('--http-port', type=int, default=8080)
        part.add_argument('--https-port', type=int, default=8443)
        if name == 'serve':
            part.add_argument('--cert')
            part.add_argument('--key')
        else:
            part.add_argument('server')
            part.add_argument('--label', default=time.strftime('%H:%M'))
            part.add_argument('--workers', type=int, default=8, help='at the same time')
            part.add_argument('--seconds', type=int, default=10, help='per measurement')
    commands.add_parser('compare')
    args = parser.parse_args()
    return {'serve': serve, 'run': run, 'compare': compare}[args.command](args)


if __name__ == '__main__':
    sys.exit(main())
