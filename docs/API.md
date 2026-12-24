# API

Written by `tools/api-doc.py` from the code, do not edit.

Everything the pages do is also possible for scripts. Create a user of its own at *System ▸ Access ▸ Users* with only the
privileges it needs, and an API key for it. Key and secret are sent like user name and password:

```sh
curl -u "$KEY:$SECRET" https://firewall.example.com/api/bergfried/service/status
curl -u "$KEY:$SECRET" -H 'Content-Type: application/json' -d '{"current":1,"rowCount":50,"hours":24,"layer":"ips"}' \
     https://firewall.example.com/api/bergfried/events/search
```

* **GET** reads, **POST** changes something. A call that needs POST answers `failed` to GET.
* `get` returns the settings as a tree, `set` takes the same tree, also only a part of it: `{"dlp": {"enabled": "1"}}`.
  Settings are only saved by that. They are used after `reconfigure` (below `service` for the policies).
* `search...`, `add...`, `get...`, `set...`, `del...` and `toggle...` manage the entries of a list. New entries get a UUID.
* Every change is a version, see *Firewall ▸ Bergfried ▸ Versions*.

Privileges that are meant for one task only: *managed by a central firewall*, *domain controller agent (report logons only)*,
*Vulnerabilities: scanner sends reports*.

## /api/bergfried/adblock

Ad blocking made easy: one form that maintains a regular Bergfried policy (origin "adblock") with the selected HaGeZi lists, plus the shared allowlist. The policy stays visible and editable in the policy grid. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `allow` | POST | allow a domain from the dashboard: add it to the shared allowlist and apply; fields: `domain` |
| `set` | POST | change settings; fields: `adblock` |

## /api/bergfried/applications

Blocked applications as tiles: maintains one regular Bergfried policy (origin "apps") with the selected app: selectors. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings; fields: `blocked`, `network` |

## /api/bergfried/central

This firewall as the central one: list of the others, versions, distribution. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `search_firewall` | GET | list |
| `get_firewall/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_firewall` | POST | new entry |
| `set_firewall/{uuid}` | POST | change an entry |
| `del_firewall/{uuid}` | POST | delete an entry |
| `toggle_firewall/{uuid}/{enabled}` | POST | switch an entry on or off |
| `status` | GET | state of this part, with problems and what they mean |
| `check` | POST | what would happen: every firewall checks the settings without using them |
| `push` | POST | fields: `comment`, `groups`, `version` |
| `diff/{version}` | GET | what changed, one line per setting |
| `certificate` | POST | SHA-256 of the certificate a firewall shows now, for the administrator to compare; fields: `url` |

## /api/bergfried/compliance

Facts for an audit. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `report/{days}` | GET | the facts for this period |

## /api/bergfried/devices

Approval of new devices, page Overview. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `choices` | GET | networks, devices, users and groups for the selection lists |
| `approve` | GET | approve a device; field `mac` |
| `revoke` | GET | take the approval back; field `mac` |
| `approve_all` | GET | all devices known at the moment |

## /api/bergfried/events

Event log (written by "bergfried.py collect"), quarantine. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `search` | GET | bootgrid search: current, rowCount, searchPhrase, plus hours, layer, action |
| `firewalls` | GET | firewalls in the central log, empty when there is none |
| `export` | GET | CSV of the current filter (at most 100000 rows) |
| `exception/{id}` | POST | something harmless was blocked: what would the exception be (GET), make it (POST); fields: `wide` |
| `quarantine` | GET | devices that are isolated |
| `release` | POST | fields: `address` |

## /api/bergfried/history

Versions of the settings of all Bergfried plugins. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `list` | GET | everything that is known |
| `diff/{from}/{to}` | GET | what changed: from a version ("before": the one before) to another one or to the settings "now" |
| `restore/{version}` | POST | go back to this version |

## /api/bergfried/incidents

Incidents: what belongs together in the event log, one entry per device. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `list` | GET | everything that is known |
| `close` | POST | status: solved, false (a false alarm, the same signs of this device do not count for 90 days) or open; fields: `id`, `note`, `status` |

## /api/bergfried/policy

Policies and custom objects (grids). Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `search_policy` | GET | list |
| `get_policy/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_policy` | POST | new entry |
| `set_policy/{uuid}` | POST | change an entry |
| `del_policy/{uuid}` | POST | delete an entry |
| `toggle_policy/{uuid}/{enabled}` | POST | switch an entry on or off |
| `search_object` | GET | list |
| `get_object/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_object` | POST | new entry |
| `set_object/{uuid}` | POST | change an entry |
| `del_object/{uuid}` | POST | delete an entry |
| `toggle_object/{uuid}/{enabled}` | POST | switch an entry on or off |

## /api/bergfried/quota

Data volume per user and device. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `search_item` | GET | list |
| `get_item/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_item` | POST | new entry |
| `set_item/{uuid}` | POST | change an entry |
| `del_item/{uuid}` | POST | delete an entry |
| `toggle_item/{uuid}/{enabled}` | POST | switch an entry on or off |
| `search_time` | GET | list |
| `get_time/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_time` | POST | new entry |
| `set_time/{uuid}` | POST | change an entry |
| `del_time/{uuid}` | POST | delete an entry |
| `toggle_time/{uuid}/{enabled}` | POST | switch an entry on or off |
| `reconfigure` | POST | use the settings that were saved |
| `status` | GET | state of this part, with problems and what they mean |
| `forgive` | POST | what this user or device has used up to now does not count any more; fields: `who` |

## /api/bergfried/remote

Called by a central firewall, with an API key of a user that only has the privilege for these functions. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `status` | GET | state of this part, with problems and what they mean |
| `events` | POST | the event log, from a number on; fields: `after` |
| `lists` | POST | lists of domains and addresses that the central firewall has downloaded: offer, put (lib/share.py); fields: `command`, `data` |
| `check` | POST | only check, change nothing |
| `import` | POST | take over what was sent |
| `confirm` | POST | confirm what was taken over; fields: `id` |

## /api/bergfried/security

Security policies: one action per application for a group of clients. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `search_policy` | GET | list |
| `get_policy/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_policy` | POST | new entry |
| `set_policy/{uuid}` | POST | change an entry |
| `del_policy/{uuid}` | POST | delete an entry |
| `toggle_policy/{uuid}/{enabled}` | POST | switch an entry on or off |
| `options` | GET | applications, protocols and gateways for the editor |

## /api/bergfried/service

Apply and status. Bergfried runs no daemon of its own: "reconfigure" renders the policy, compiles it into the native engines and reloads them. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `reconfigure` | POST | use the settings that were saved |
| `report/{hours}` | GET | dashboard data |
| `overview` | GET | which protection applies to which network and device |
| `mailtest` | POST | send a report now, with the settings saved last |
| `selftest` | GET | try whether the protections work |
| `status` | GET | state of this part, with problems and what they mean |

## /api/bergfried/settings

General settings. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |

## /api/bergfried/vulnerabilities

Holes of the devices from the reports of a scanner. Plugin `os-bergfried`.

| Call | Method | |
|---|---|---|
| `list` | GET | everything that is known |
| `import` | POST | the report itself is the body of the request: XML of Greenbone or CSV. Also for scripts: curl -u key:secret --data-binary @report.xml -H "Content-Type: application/octet-stream" .../import |
| `forget` | POST | fields: `address` |

## /api/bergfried/dpi

Deep packet inspection settings. The daemon is configured by the Bergfried compiler from the policies, so applying recompiles all policies. Plugin `os-bergfried-dpi`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `reconfigure` | POST | use the settings that were saved |
| `status` | GET | state of this part, with problems and what they mean |
| `stats` | GET | statistics |
| `flush` | POST | empty the table |

## /api/bergfried/encdns

Encrypted DNS (DoT, DoH) answered by Unbound. Plugin `os-bergfried-encdns`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `reconfigure` | POST | use the settings that were saved |
| `status` | GET | state of this part, with problems and what they mean |

## /api/bergfried/cloud

Rules for cloud services. The service is the one of the HTML filter, so is applying the settings. Plugin `os-bergfried-htmlfilter`.

| Call | Method | |
|---|---|---|
| `search_rule` | GET | list |
| `get_rule/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_rule` | POST | new entry |
| `set_rule/{uuid}` | POST | change an entry |
| `del_rule/{uuid}` | POST | delete an entry |
| `toggle_rule/{uuid}/{enabled}` | POST | switch an entry on or off |
| `status` | GET | state of this part, with problems and what they mean |

## /api/bergfried/dlp

Data loss prevention in uploads. The service is the one of the HTML filter, so is applying the settings. Plugin `os-bergfried-htmlfilter`.

| Call | Method | |
|---|---|---|
| `search_rule` | GET | list |
| `get_rule/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_rule` | POST | new entry |
| `set_rule/{uuid}` | POST | change an entry |
| `del_rule/{uuid}` | POST | delete an entry |
| `toggle_rule/{uuid}/{enabled}` | POST | switch an entry on or off |
| `search_document` | GET | list |
| `del_document/{uuid}` | POST | delete an entry |
| `upload_document` | POST | Only a fingerprint of the document is kept, its text can not be read from it.; fields: `data`, `name` |
| `status` | GET | state of this part, with problems and what they mean |

## /api/bergfried/htmlfilter

HTML filter: advertisements and cookie notices in decrypted pages. Plugin `os-bergfried-htmlfilter`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `reconfigure` | POST | use the settings that were saved |
| `status` | GET | state of this part, with problems and what they mean |

## /api/bergfried/sandbox

Sandbox. The service is the one of the HTML filter, so is applying the settings. Plugin `os-bergfried-htmlfilter`.

| Call | Method | |
|---|---|---|
| `status` | GET | state of this part, with problems and what they mean |
| `test` | POST | with the settings that are saved |

## /api/bergfried/endpoints

State of the computers from Wazuh. Plugin `os-bergfried-identity`.

| Call | Method | |
|---|---|---|
| `status` | GET | state of this part, with problems and what they mean |
| `test` | POST | test the connection with the settings that were saved |
| `run` | POST | start it now |

## /api/bergfried/gworkspace

Shared files and programs in Google Workspace. Plugin `os-bergfried-identity`.

| Call | Method | |
|---|---|---|
| `status` | GET | state of this part, with problems and what they mean |
| `run` | POST | start it now |
| `accept` | POST | fields: `id` |

## /api/bergfried/identity

User identification: settings, the endpoint for the domain controller agents, the user monitor. Plugin `os-bergfried-identity`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `reconfigure` | POST | use the settings that were saved |
| `ingest` | POST | logon events from a domain controller agent: {"dc": "dc03", "version": "1.0", "events": [{"id": 4768, "time": 1766390000, "user": "jdoe", "domain": "INTERN", "ip": "192.168.40.23", "workstation": "PC23"}]} An empty event list is a heartbeat. |
| `sessions` | GET | who is logged on where |
| `group_list` | GET | groups of the directories |
| `logoff` | POST | fields: `address` |
| `agent` | GET | the agent script for the domain controllers |

## /api/bergfried/m365

Shared files and programs in Microsoft 365. Plugin `os-bergfried-identity`.

| Call | Method | |
|---|---|---|
| `status` | GET | state of this part, with problems and what they mean |
| `run` | POST | start it now |
| `accept` | POST | fields: `id` |

## /api/bergfried/misp

Threat intelligence from a MISP server. Plugin `os-bergfried-misp`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `reconfigure` | POST | use the settings that were saved |
| `status` | GET | state of this part, with problems and what they mean |

## /api/bergfried/tls

TLS inspection: who is redirected to the Squid web proxy (os-squid) and what is never decrypted. SSL bump itself stays in the Squid plugin. Plugin `os-bergfried-tls`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `reconfigure` | POST | use the settings that were saved |
| `refused` | GET | servers whose programs do not accept the certificate of the firewall |
| `except` | POST | no longer decrypt these servers for single users and devices: "www.google.com=user:lars,...", remove=1 takes them back; fields: `pairs`, `remove` |
| `exempt` | POST | no longer decrypt these servers, the caller applies the settings afterwards; fields: `hosts` |
| `status` | GET | state of this part, with problems and what they mean |
| `setup` | POST | set up the web proxy, and on request the malware scan, with one click; fields: `legal`, `malware`, `proxy` |
| `ca_info` | GET | the certificate authority of the TLS inspection |
| `ca` | GET | its certificate as a file |

## /api/bergfried/waf

Web application firewall in front of own web servers. Plugin `os-bergfried-waf`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `search_site` | GET | list |
| `get_site/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_site` | POST | new entry |
| `set_site/{uuid}` | POST | change an entry |
| `del_site/{uuid}` | POST | delete an entry |
| `toggle_site/{uuid}/{enabled}` | POST | switch an entry on or off |
| `allow/{uuid}` | POST | a false alarm: switch a rule off for one site, below a path or everywhere; fields: `entry` |
| `reconfigure` | POST | use the settings that were saved |
| `signout` | POST | everybody has to sign in again |
| `status` | GET | state of this part, with problems and what they mean |

## /api/bergfried/yara

YARA rules for ClamAV. Plugin `os-bergfried-yara`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `reconfigure` | POST | use the settings that were saved |
| `status` | GET | state of this part, with problems and what they mean |

## /api/geoblock/service

 Plugin `os-geoblock`.

| Call | Method | |
|---|---|---|
| `reconfigure` | POST | apply settings: render config, register aliases, download data (only when due) and fill tables |
| `update` | POST | manual download, the backend still refuses to fetch more often than once every 24 hours |
| `status` | GET | state of this part, with problems and what they mean |
| `stats/{hours}/{interfaces}/{action}` | GET | access statistics per country |
| `lookup/{address}` | GET | which country and list an address belongs to |

## /api/geoblock/settings

 Plugin `os-geoblock`.

| Call | Method | |
|---|---|---|
| `get` | GET | the settings |
| `set` | POST | change settings |
| `search_list` | GET | list |
| `get_list/{uuid}` | GET | one entry, without UUID an empty one with the defaults |
| `add_list` | POST | new entry |
| `set_list/{uuid}` | POST | change an entry |
| `del_list/{uuid}` | POST | delete an entry |
| `toggle_list/{uuid}/{enabled}` | POST | switch an entry on or off |
