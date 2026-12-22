#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 The Bergfried Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Group membership for Bergfried policies with groups, read from the LDAP
 * server (Active Directory) selected for os-bergfried-identity, nested
 * groups included. Uses the connection settings of System: Access: Servers.
 *
 *   identity_groups.php sync   groups used by policies -> groups.json
 *   identity_groups.php list   all group names (JSON), for the GUI
 */

require_once('config.inc');
require_once('auth.inc');

const BASE_DIR = '/var/db/bergfried/identity';
/* Active Directory: members of a group and of all groups nested in it */
const AD_IN_CHAIN = '1.2.840.113556.1.4.1941';

function out($data)
{
    echo json_encode($data) . "\n";
}

function ldap_open($server)
{
    $url = strstr($server['ldap_urltype'] ?? '', 'SSL') ? 'ldaps://' : 'ldap://';
    $url .= strpos($server['host'], ':') !== false ? "[{$server['host']}]" : $server['host'];
    if (!empty($server['ldap_port'])) {
        $url .= ':' . $server['ldap_port'];
    }
    /* same TLS handling as OPNsense\Auth\LDAP */
    if (strstr($server['ldap_urltype'] ?? '', 'Standard')) {
        ldap_set_option(null, LDAP_OPT_X_TLS_REQUIRE_CERT, LDAP_OPT_X_TLS_NEVER);
    } else {
        ldap_set_option(null, LDAP_OPT_X_TLS_REQUIRE_CERT, LDAP_OPT_X_TLS_HARD);
        ldap_set_option(null, LDAP_OPT_X_TLS_CACERTFILE, '/usr/local/etc/ssl/cert.pem');
    }
    $link = @ldap_connect($url);
    if ($link === false) {
        throw new Exception("unable to connect to {$url}");
    }
    ldap_set_option($link, LDAP_OPT_PROTOCOL_VERSION, 3);
    ldap_set_option($link, LDAP_OPT_REFERRALS, 0);
    ldap_set_option($link, LDAP_OPT_NETWORK_TIMEOUT, 15);
    if (strstr($server['ldap_urltype'] ?? '', 'StartTLS') && !@ldap_start_tls($link)) {
        throw new Exception('StartTLS failed: ' . ldap_error($link));
    }
    if (!@ldap_bind($link, $server['ldap_binddn'] ?? null, $server['ldap_bindpw'] ?? null)) {
        throw new Exception('bind failed: ' . ldap_error($link));
    }
    return $link;
}

/**
 * search with paging (Active Directory returns at most 1000 entries per page)
 */
function ldap_search_all($link, $base, $filter, $attributes, $limit = 50000)
{
    $result = [];
    $cookie = '';
    do {
        $controls = [['oid' => LDAP_CONTROL_PAGEDRESULTS, 'value' => ['size' => 500, 'cookie' => $cookie]]];
        $search = @ldap_search($link, $base, $filter, $attributes, 0, 0, 30, LDAP_DEREF_NEVER, $controls);
        if ($search === false) {
            throw new Exception(ldap_error($link));
        }
        $errcode = $dn = $errmsg = $referrals = $ctrls = null;
        ldap_parse_result($link, $search, $errcode, $dn, $errmsg, $referrals, $ctrls);
        $entries = ldap_get_entries($link, $search);
        for ($i = 0; $i < ($entries['count'] ?? 0); $i++) {
            $result[] = $entries[$i];
        }
        $cookie = $ctrls[LDAP_CONTROL_PAGEDRESULTS]['value']['cookie'] ?? '';
    } while (!empty($cookie) && count($result) < $limit);
    return $result;
}

function first_value($entry, $attribute)
{
    $attribute = strtolower($attribute);
    return isset($entry[$attribute][0]) ? (string)$entry[$attribute][0] : null;
}

function group_members($link, $server, $name)
{
    $base = $server['ldap_basedn'] ?? '';
    $userattr = strtolower($server['ldap_attr_user'] ?? 'samaccountname');
    $escaped = ldap_escape($name, '', LDAP_ESCAPE_FILTER);
    $groups = ldap_search_all($link, $base,
        "(&(|(objectClass=group)(objectClass=groupOfNames)(objectClass=posixGroup))(|(cn={$escaped})(sAMAccountName={$escaped})))",
        ['dn', 'cn', 'member', 'memberuid'], 2);
    if (empty($groups)) {
        throw new Exception('group not found in the directory');
    }
    $group = $groups[0];
    $dn = $group['dn'];
    $members = [];
    try {
        /* Active Directory: nested membership in one query */
        $filter = '(&(objectClass=user)(memberOf:' . AD_IN_CHAIN . ':=' . ldap_escape($dn, '', LDAP_ESCAPE_FILTER) . '))';
        foreach (ldap_search_all($link, $base, $filter, [$userattr]) as $entry) {
            if (($value = first_value($entry, $userattr)) !== null) {
                $members[] = strtolower($value);
            }
        }
    } catch (Exception $e) {
        /* other directories: direct members only */
        for ($i = 0; $i < ($group['memberuid']['count'] ?? 0); $i++) {
            $members[] = strtolower($group['memberuid'][$i]);
        }
        for ($i = 0; $i < ($group['member']['count'] ?? 0); $i++) {
            if (preg_match('/^(?:uid|cn)=([^,]+),/i', $group['member'][$i], $m)) {
                $members[] = strtolower($m[1]);
            }
        }
    }
    $members = array_values(array_unique($members));
    sort($members);
    return ['name' => first_value($group, 'cn') ?? $name, 'dn' => $dn, 'members' => $members];
}

function used_groups($cnf)
{
    $result = [];
    /* single policies and security policies */
    foreach (['policies', 'security'] as $section) {
        if (!isset($cnf->OPNsense->Bergfried->$section)) {
            continue;
        }
        foreach ($cnf->OPNsense->Bergfried->$section->children() as $policy) {
            if ((string)$policy->enabled != '1') {
                continue;
            }
            foreach (explode(',', (string)$policy->users) as $entry) {
                if (strpos($entry, 'group:') === 0 && trim(substr($entry, 6)) !== '') {
                    $result[strtolower(trim(substr($entry, 6)))] = trim(substr($entry, 6));
                }
            }
        }
    }
    return $result;
}

$mode = $argv[1] ?? 'sync';
$cnf = OPNsense\Core\Config::getInstance()->object();
$settings = $cnf->OPNsense->BergfriedIdentity ?? null;
if ($settings === null || (string)$settings->enabled != '1' || empty((string)$settings->ldap_server)) {
    out(['status' => 'disabled']);
    exit(0);
}
$server = auth_get_authserver((string)$settings->ldap_server);
if (empty($server) || strpos($server['type'] ?? '', 'ldap') !== 0) {
    out(['status' => 'error', 'message' => 'LDAP server not found']);
    exit(1);
}

try {
    $link = ldap_open($server);
} catch (Exception $e) {
    out(['status' => 'error', 'message' => $e->getMessage()]);
    if ($mode != 'sync') {
        exit(1);
    }
    $link = null;
}

if ($mode == 'list') {
    $names = [];
    foreach (ldap_search_all($link, $server['ldap_basedn'] ?? '', '(|(objectClass=group)(objectClass=groupOfNames)(objectClass=posixGroup))', ['cn'], 5000) as $entry) {
        if (($name = first_value($entry, 'cn')) !== null) {
            $names[] = $name;
        }
    }
    natcasesort($names);
    out(['status' => 'ok', 'groups' => array_values($names)]);
    exit(0);
}

/* sync: keep the last known members when the directory can not be reached */
@mkdir(BASE_DIR, 0750, true);
$filename = BASE_DIR . '/groups.json';
$previous = json_decode(@file_get_contents($filename) ?: '{}', true) ?: [];
$groups = [];
foreach (used_groups($cnf) as $key => $name) {
    $item = $previous[$key] ?? ['name' => $name, 'members' => []];
    try {
        if ($link === null) {
            throw new Exception('directory not reachable');
        }
        $item = group_members($link, $server, $name);
        $item['synced'] = time();
        unset($item['error']);
    } catch (Exception $e) {
        $item['error'] = $e->getMessage();
    }
    $groups[$key] = $item;
}
file_put_contents($filename . '.tmp', json_encode($groups));
rename($filename . '.tmp', $filename);
out(['status' => 'ok', 'groups' => count($groups)]);
