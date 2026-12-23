#!/usr/bin/env python3
""" asks a resolver over every encrypted way: encdns-query.py <address> <name of the certificate> <file with the CA> <question> """
import sys

import dns.message
import dns.query

address, server, ca, question = sys.argv[1:5]
port = int(sys.argv[5]) if len(sys.argv) > 5 else 853
ask = dns.message.make_query(question, 'A')
WAYS = {
    'DoT': lambda: dns.query.tls(ask, address, timeout=6, server_hostname=server, verify=ca),
    'DoH': lambda: dns.query.https(ask, 'https://%s:4443/dns-query' % server, timeout=6, bootstrap_address=address, verify=ca, http_version=dns.query.HTTPVersion.HTTP_2),
    'DoH3': lambda: dns.query.https(ask, 'https://%s:4443/dns-query' % server, timeout=6, bootstrap_address=address, verify=ca, http_version=dns.query.HTTPVersion.HTTP_3),
    'DoQ': lambda: dns.query.quic(ask, address, port=port, timeout=6, server_hostname=server, verify=ca),
}
for name, way in WAYS.items():
    try:
        answer = ' '.join(str(x) for y in way().answer for x in y) or 'nothing'
    except Exception as exc:
        answer = 'error %s %s' % (type(exc).__name__, str(exc)[:80])
    print('%s=%s' % (name, answer))
