"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    New signatures for ClamAV. A request to read them again is ignored
    without an error while ClamAV is still reading the last ones, which takes
    a minute with all signatures: two changes shortly after each other, and
    the second one is not in use until the next change. So every request puts
    down a signature for a random text; until ClamAV finds that text, the
    request is repeated every minute.
"""
import hashlib
import os
import socket
import struct
import uuid

DIRECTORY = os.environ.get('BERGFRIED_CLAMAV_DIR', '/var/db/clamav')
ADDRESS = ('127.0.0.1', 3310)
# not yet confirmed: holds the text
PENDING = '/var/db/bergfried/clamav_pending'


def command(data, address=ADDRESS):
    """ :return: answer of ClamAV, empty without one """
    try:
        with socket.create_connection(address, 5) as connection:
            connection.settimeout(20)
            connection.sendall(data)
            return connection.recv(4096).rstrip(b'\0').decode(errors='replace')
    except OSError:
        return ''


def answers(ask=command):
    return ask(b'zPING\0') == 'PONG'


def reload(directory=DIRECTORY, pending=PENDING, ask=command):
    """ to be called after the signatures were written """
    text = 'bergfried %s' % uuid.uuid4()
    for filename, content in (
            (os.path.join(directory, 'bergfried-loaded.hsb'), '%s:%d:Bergfried.Loaded:73\n' % (hashlib.sha256(text.encode()).hexdigest(), len(text))),
            (pending, text)):
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        with open(filename + '.tmp', 'w') as handle:
            handle.write(content)
        os.chmod(filename + '.tmp', 0o644)
        os.replace(filename + '.tmp', filename)
    ask(b'zRELOAD\0')


def confirm(pending=PENDING, ask=command):
    """ every minute. :return: False while ClamAV works without the last signatures """
    try:
        with open(pending) as handle:
            text = handle.read().encode()
    except OSError:
        return True
    answer = ask(b'zINSTREAM\0' + struct.pack('>I', len(text)) + text + struct.pack('>I', 0))
    if 'Bergfried.Loaded' in answer:
        try:
            os.unlink(pending)
        except OSError:
            pass
        return True
    if answer:
        ask(b'zRELOAD\0')
    return False
