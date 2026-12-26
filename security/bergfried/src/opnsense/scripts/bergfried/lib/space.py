"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Space on the disk. The limits are shares with an upper bound: 5 % of a small RAM disk is little, 5 % of 2 TB is not.
"""
import os

MB = 1 << 20
# the state, the logs, the settings, temporary files
PLACES = ('/var/log', '/conf', '/tmp')


def free(path):
    """ :return: (bytes that are free, bytes altogether), None when it is not there """
    try:
        info = os.statvfs(path)
    except OSError:
        return None
    # below the reserve of UFS the number is negative, which looks huge here
    left = info.f_bavail if info.f_bavail <= info.f_blocks else 0
    return (left * info.f_frsize, info.f_blocks * info.f_frsize) if info.f_blocks else None


def level(space):
    if space is None:
        return 'ok'
    left, size = space
    if left < min(200 * MB, size * .05):
        return 'fail'
    return 'warn' if left < min(1024 * MB, size * .1) else 'ok'


def low(path):
    return level(free(path)) == 'fail'


def full(path):
    """ nothing can be written any more """
    space = free(path)
    return space is not None and space[0] < 4 * MB


def places(state_dir):
    """ :return: [(path, free, size)], file systems that share their space only once """
    result, seen = [], set()
    for path in (state_dir,) + PLACES:
        space = free(path)
        if space is None or space in seen:
            continue
        seen.add(space)
        result.append((path,) + space)
    return result
