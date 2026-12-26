"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Writing files so that a power failure or a full disk leaves the old or the new content, never half of it.
"""
import errno
import json
import os


def write(filename, content, mode=None, backup=False, in_place=False):
    """
    :param content: text, bytes or something for JSON
    :param backup: keep a second copy (.bak), lib/mend.py takes it when this one is damaged
    :param in_place: on a full disk overwrite the old file when it is large enough: the new content matters more
    """
    if not isinstance(content, (str, bytes)):
        content = json.dumps(content)
    data = content if isinstance(content, bytes) else content.encode()
    directory = os.path.dirname(filename)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = '%s.tmp' % filename
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o666 if mode is None else mode), 'wb') as handle:
            handle.write(data)
            handle.flush()
            # without this the new name can be on the disk before the content is
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, filename)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if not in_place or exc.errno not in (errno.ENOSPC, errno.EDQUOT) or not _overwrite(filename, data):
            raise
    if backup:
        write('%s.bak' % filename, data, mode)


def _overwrite(filename, data):
    """ :return: False when the file would have to grow """
    try:
        if len(data) > max(os.stat(filename).st_blocks * 512, os.path.getsize(filename)):
            return False
        with open(filename, 'r+b') as handle:
            handle.write(data)
            handle.truncate()
        return True
    except OSError:
        return False
