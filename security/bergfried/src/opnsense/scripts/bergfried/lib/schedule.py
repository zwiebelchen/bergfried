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

    Schedules of Firewall: Schedules, evaluated like OPNsense does it for its
    own rules (filter_get_time_based_rule_status() in filter.inc):

    - a schedule is active when one of its time ranges matches
    - a time range matches when "now" is inside its hours (none: all day)
      and today is one of its weekdays (1 = Monday ... 7 = Sunday) or, without
      weekdays, one of its day/month pairs
"""
import datetime


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _minutes(text):
    hour, _, minute = text.strip().partition(':')
    return int(hour) * 60 + int(minute or 0)


def parse_schedules(raw):
    """ {name: [time ranges]} from the rendered config """
    result = {}
    for item in _as_list(raw):
        if isinstance(item, dict) and item.get('name'):
            result[item['name']] = [x for x in _as_list(item.get('timerange')) if isinstance(x, dict)]
    return result


def is_active(timeranges, now=None):
    now = now or datetime.datetime.now()
    current = now.hour * 60 + now.minute
    for timerange in timeranges:
        matched = True
        if timerange.get('hour'):
            try:
                start, end = timerange['hour'].split('-', 1)
                matched = _minutes(start) <= current < _minutes(end)
            except ValueError:
                continue
        if not matched:
            continue
        if timerange.get('position'):
            weekdays = [x.strip() for x in str(timerange['position']).split(',')]
            if str(now.isoweekday()) in weekdays:
                return True
        else:
            months = [x.strip() for x in str(timerange.get('month') or '').split(',') if x.strip()]
            days = [x.strip() for x in str(timerange.get('day') or '').split(',') if x.strip()]
            if not months or len(days) != len(months):
                continue
            for day, month in zip(days, months):
                try:
                    if int(day) == now.day and int(month) == now.month:
                        return True
                except ValueError:
                    continue
    return False
