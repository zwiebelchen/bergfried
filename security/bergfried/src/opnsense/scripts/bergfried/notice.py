#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Tells people whose data volume is used up (lib/quota.py) why nothing works any
    more: pf sends their plain HTTP here. That is what telephones and computers use to
    find out whether the network has internet, so most of them show the page by themselves.

    Runs without rights and knows nothing but the file with who, how much and until when.
"""
import html
import http.server
import json
import os
import socket
import sys
import threading

PORT = 8099
ADDRESSES = ('127.0.0.1', 'fd62:6572:6766::1')
TEXTS = {
    'de': ('Datenvolumen verbraucht', 'Für dieses Gerät ist das Internet gesperrt, weil das Datenvolumen verbraucht ist.', 'Kontingent', 'Weiter geht es am', '%d.%m.%Y',
           {'day': 'pro Tag', 'week': 'pro Woche', 'month': 'pro Monat'}, 'Ihr Administrator kann es vorher freigeben.'),
    'en': ('Data volume used up', 'The internet is blocked for this device because its data volume is used up.', 'Quota', 'It works again on', '%Y-%m-%d',
           {'day': 'per day', 'week': 'per week', 'month': 'per month'}, 'Your administrator can release it earlier.')}


def page(about, language):
    import datetime
    language = 'de' if language.strip().lower().startswith('de') else 'en'
    title, text, quota, until, form, periods, more = TEXTS[language]
    lines = ''
    if about:
        try:
            day = datetime.date.fromisoformat(about['until']).strftime(form)
        except (KeyError, ValueError):
            day = ''
        lines = '<p>%s: %s, %s MB %s</p><p>%s <strong>%s</strong>.</p>' % (quota, html.escape(str(about.get('name'))), int(about.get('limit') or 0), periods.get(about.get('period'), ''), until, day)
    return ('<!DOCTYPE html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>%s</title><style>body{font-family:sans-serif;max-width:34em;margin:3em auto;'
            'padding:0 1em;color:#222;background:#fff}h1{font-size:1.4em}@media(prefers-color-scheme:dark){body{color:#ddd;background:#1c1c1c}}</style></head><body><h1>%s</h1><p>%s</p>%s<p>%s</p></body></html>'
            % (language, title, title, text, lines, more)).encode()


class Handler(http.server.BaseHTTPRequestHandler):
    filename, timeout = '', 10

    def log_message(self, *args):
        pass

    def do_GET(self):
        try:
            with open(self.filename) as handle:
                about = json.load(handle).get(self.client_address[0])
        except (OSError, ValueError, AttributeError):
            about = None
        data = page(about, self.headers.get('Accept-Language') or '')
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)
        self.close_connection = True

    do_HEAD = do_POST = do_GET


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # without the search for the name of the address
        socket.socket.bind(self.socket, self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name, self.server_port = 'bergfried', self.server_address[1]


def serve(filename, port=PORT, addresses=ADDRESSES):
    Handler.filename, result = filename, []
    for address in addresses:
        family = type('Server', (Server,), {'address_family': socket.AF_INET6 if ':' in address else socket.AF_INET})
        try:
            server = family((address, port), Handler)
        except OSError:
            # the IPv6 address is only there with the TLS inspection
            continue
        threading.Thread(target=server.serve_forever, daemon=True).start()
        result.append(server)
    return result


if __name__ == '__main__':
    if not serve(sys.argv[1] if len(sys.argv) > 1 else os.devnull):
        sys.exit('no address')
    threading.Event().wait()
