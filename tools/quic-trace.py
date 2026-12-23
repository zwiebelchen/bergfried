#!/usr/bin/env python3
""" what a QUIC server says during the handshake, frame by frame: quic-trace.py <address> <port> <name of the certificate> <file with the CA> """
import asyncio
import json
import sys

from aioquic.asyncio.client import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.logger import QuicLogger


async def main(address, port, name, ca):
    logger = QuicLogger()
    config = QuicConfiguration(is_client=True, alpn_protocols=['doq'], server_name=name, quic_logger=logger, idle_timeout=4)
    config.load_verify_locations(ca)
    try:
        async with connect(address, int(port), configuration=config):
            print('connected')
    except Exception as exc:
        print('error %s %s' % (type(exc).__name__, exc))
    for trace in logger.to_dict()['traces'][:1]:
        for event in trace['events'][:40]:
            if 'packet' in event['name'] or 'close' in event['name'] or 'drop' in event['name']:
                data = event['data']
                print('%-28s %-10s %s' % (event['name'], (data.get('header') or {}).get('packet_type', ''), json.dumps([
                    {k: v for k, v in x.items() if k in ('frame_type', 'offset', 'length', 'error_code', 'reason', 'error_space', 'raw_error_code', 'acked_ranges')}
                    for x in data.get('frames') or []] or {k: v for k, v in data.items() if k != 'header'})[:300]))

asyncio.run(main(*sys.argv[1:5]))
