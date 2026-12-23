"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Source "quota": who has used up the time for an application (lib/apptime.py).
    Only used by the policies that Bergfried makes for this itself.
"""
import json
import os


class Source:
    prefixes = ('quota',)

    def __init__(self, state_dir):
        try:
            with open(os.path.join(state_dir, 'quota_over.json')) as handle:
                self.over = json.load(handle)
        except (OSError, ValueError):
            self.over = {}

    def resolve(self, entries):
        return {y for x in entries for y in self.over.get(x.split(':', 1)[1]) or []}, []
