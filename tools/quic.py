#!/usr/bin/env python3
"""
A small QUIC server and client for tools/test-opnsense.py (needs aioquic)

  quic.py server <certificate> <key> <address> ...
  quic.py client <address> <server name>     prints "connected" or the reason why not
"""
import asyncio
import ssl
import sys

from aioquic.asyncio import connect, serve
from aioquic.quic.configuration import QuicConfiguration


async def server(certificate, key, *addresses):
    configuration = QuicConfiguration(is_client=False, alpn_protocols=['h3'])
    configuration.load_cert_chain(certificate, key)
    for address in addresses:
        for port in (443, 8443):
            await serve(address, port, configuration=configuration)
    await asyncio.Future()


async def client(address, name):
    configuration = QuicConfiguration(is_client=True, alpn_protocols=['h3'], server_name=name, verify_mode=ssl.CERT_NONE)

    async def attempt():
        async with connect(address, 443, configuration=configuration) as connection:
            await connection.ping()
            # the verdict of an intrusion prevention may come after the first packets
            await asyncio.sleep(1)
            await connection.ping()
    try:
        await asyncio.wait_for(attempt(), 6)
        print('connected')
    except (asyncio.TimeoutError, ConnectionError, OSError) as exc:
        print('no connection (%s)' % type(exc).__name__)

if __name__ == '__main__':
    asyncio.run({'server': server, 'client': client}[sys.argv[1]](*sys.argv[2:]))
