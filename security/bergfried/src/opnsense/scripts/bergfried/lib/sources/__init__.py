"""
    Copyright (c) 2026 The Bergfried Project
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    Sources: who is behind an address. A policy can name users and groups
    (field "users": user:<name>, group:<name>) in addition to its local
    network, like the user groups of a FortiGate policy. Plugins install a
    module here with a class Source:

        class Source:
            prefixes = ('user', 'group')

            def __init__(self, state_dir): ...

            def resolve(self, entries):
                # :return: (addresses of the logged on users, warnings)

    os-bergfried-identity provides the users logged on at Active Directory.
"""
import importlib
import pkgutil
import syslog


def load_sources(state_dir):
    """ :return: {prefix: Source instance} """
    result = {}
    for module_info in pkgutil.iter_modules(__path__):
        try:
            module = importlib.import_module('%s.%s' % (__name__, module_info.name))
            source = module.Source(state_dir)
        except Exception as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: unable to load source %s (%s)' % (module_info.name, exc))
            continue
        for prefix in getattr(source, 'prefixes', ()):
            result[prefix] = source
    return result
