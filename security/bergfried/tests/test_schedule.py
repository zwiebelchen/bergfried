"""
Tests for policy schedules: evaluation like filter_get_time_based_rule_status()
and the effect on the compiled policies.
"""
import datetime
import json

import pytest

from test_compiler import render
import lib.schedule as schedule
from lib.compiler import compile_policy
from lib.config import load_policy

WORKDAYS = [{'position': '1,2,3,4,5', 'hour': '8:00-17:00'}]

CONFIG = """
<opnsense>
<interfaces><lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan></interfaces>
<schedules>
  <schedule><name>work</name><descr>Working hours</descr>
    <timerange><position>1,2,3,4,5</position><hour>8:00-17:00</hour></timerange>
  </schedule>
  <schedule><name>holidays</name>
    <timerange><month>12,1</month><day>24,1</day><hour>0:0-24:0</hour></timerange>
  </schedule>
</schedules>
<OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <policies>
    <policy uuid="dddddddd-0000-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>lan</network>
      <selectors>custom:11111111-0000-0000-0000-000000000001</selectors><schedule>work</schedule>
    </policy>
    <policy uuid="dddddddd-0000-0000-0000-000000000002">
      <enabled>1</enabled><sequence>20</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>lan</network>
      <selectors>custom:11111111-0000-0000-0000-000000000001</selectors><schedule>gone</schedule>
    </policy>
  </policies>
  <objects>
    <object uuid="11111111-0000-0000-0000-000000000001">
      <enabled>1</enabled><name>Social</name><networks>198.51.100.0/24</networks><domains>social.example</domains>
    </object>
  </objects>
</Bergfried></OPNsense></opnsense>
"""


def at(year, month, day, hour, minute=0):
    return datetime.datetime(year, month, day, hour, minute)


def test_weekdays_and_hours():
    assert schedule.is_active(WORKDAYS, at(2026, 12, 21, 8, 0))       # Monday 08:00
    assert schedule.is_active(WORKDAYS, at(2026, 12, 25, 16, 59))     # Friday
    assert not schedule.is_active(WORKDAYS, at(2026, 12, 21, 17, 0))  # end is exclusive
    assert not schedule.is_active(WORKDAYS, at(2026, 12, 27, 10, 0))  # Sunday
    assert schedule.is_active([{'position': '7'}], at(2026, 12, 27, 23, 59))   # no hours: all day
    assert schedule.is_active([{'position': '6', 'hour': '0:0-24:0'}], at(2026, 12, 26, 23, 59))


def test_dates():
    ranges = [{'month': '12,1', 'day': '24,1', 'hour': '0:0-24:0'}]
    assert schedule.is_active(ranges, at(2026, 12, 24, 12))
    assert schedule.is_active(ranges, at(2027, 1, 1, 0, 30))
    assert not schedule.is_active(ranges, at(2026, 12, 25, 12))
    assert not schedule.is_active([{'month': '12', 'day': '24,25'}], at(2026, 12, 24, 12))   # invalid


def test_parse(tmp_path):
    policy = load_policy(render(tmp_path, CONFIG))
    assert set(policy['schedules']) == {'work', 'holidays'}
    assert policy['schedules']['work'] == WORKDAYS
    assert [x['schedule'] for x in policy['policies']] == ['work', 'gone']


@pytest.fixture
def clock(monkeypatch):
    class Clock(datetime.datetime):
        current = at(2026, 12, 21, 10)

        @classmethod
        def now(cls, tz=None):
            return cls.current

    monkeypatch.setattr(schedule.datetime, 'datetime', Clock)
    return Clock


def test_compile_follows_schedule(tmp_path, clock):
    state = tmp_path / 'state'
    status = compile_policy(render(tmp_path, CONFIG), str(state))[0]
    assert status['schedule_state'] == {'dddddddd-0000-0000-0000-000000000001': True,
                                        'dddddddd-0000-0000-0000-000000000002': True}
    assert status['policies']['dddddddd-0000-0000-0000-000000000001']['layers'] == ['pf', 'dns']
    assert any('does not exist' in x for x in status['policies']['dddddddd-0000-0000-0000-000000000002']['warnings'])

    clock.current = at(2026, 12, 21, 18)
    status = compile_policy(render(tmp_path, CONFIG), str(state))[0]
    assert status['schedule_state']['dddddddd-0000-0000-0000-000000000001'] is False
    item = status['policies']['dddddddd-0000-0000-0000-000000000001']
    assert item['layers'] == [] and item['inactive'] == 'outside schedule work'
    rules = json.loads((state / 'pf_rules.json').read_text())['rules']
    assert [x['uuid'] for x in rules] == ['dddddddd-0000-0000-0000-000000000002']
    dns = json.loads((state / 'dns_policies.json').read_text())
    assert [x['uuid'] for x in dns['policies']] == ['dddddddd-0000-0000-0000-000000000002']


def test_schedule_command(tmp_path, clock, monkeypatch, capsys):
    """ cron: apply only when a schedule started or ended """
    import bergfried as cli
    policy_file = render(tmp_path, CONFIG)
    state = tmp_path / 'state'
    monkeypatch.setattr(cli, 'POLICY_FILE', policy_file)
    monkeypatch.setattr(cli, 'STATE_DIR', str(state))
    calls = []
    monkeypatch.setattr(cli, 'configctl', lambda *args: calls.append(args) or '')
    monkeypatch.setattr(cli, 'compile_policy', lambda f, d: compile_policy(policy_file, str(state)))
    compile_policy(policy_file, str(state))
    assert cli.main(['bergfried.py', 'schedule']) == 0
    assert 'unchanged' in capsys.readouterr().out and calls == []
    clock.current = at(2026, 12, 21, 18)
    assert cli.main(['bergfried.py', 'schedule']) == 0
    assert 'applied' in capsys.readouterr().out
    assert ('filter', 'reload') in calls and ('unbound', 'dnsbl') in calls
    assert ('template', 'reload', 'OPNsense/Bergfried') not in calls
