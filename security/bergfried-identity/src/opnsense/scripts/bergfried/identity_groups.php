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
 * Several directories: a group without a domain is looked for in all of them,
 * DOMAIN\group and group@domain.tld only in this one. Members are written as
 * user@domain.tld, the same name in two domains is two people.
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

/**
 * long name of the domain from the base DN: DC=intern,DC=example,DC=com
 */
function domain_of($server)
{
    preg_match_all('/(?:^|,)\s*dc=([^,]+)/i', $server['ldap_basedn'] ?? '', $m);
    return strtolower(implode('.', array_map('trim', $m[1])));
}

/**
 * short name of the domain (NetBIOS), logon events use it
 */
function netbios_of($link, $fqdn)
{
    try {
        $root = @ldap_get_entries($link, @ldap_read($link, '', '(objectClass=*)', ['configurationNamingContext']));
        $base = $root[0]['configurationnamingcontext'][0] ?? '';
        if ($base !== '') {
            $filter = '(&(nETBIOSName=*)(dnsRoot=' . ldap_escape($fqdn, '', LDAP_ESCAPE_FILTER) . '))';
            foreach (ldap_search_all($link, 'CN=Partitions,' . $base, $filter, ['nETBIOSName'], 1) as $entry) {
                return strtolower((string)first_value($entry, 'netbiosname'));
            }
        }
    } catch (Throwable $e) {
        /* no Active Directory */
    }
    return '';
}

/**
 * @return array [name of the group, long name of the domain or '']
 */
function split_group($name, $domains)
{
    $parts = strpos($name, '\\') !== false ? explode('\\', $name, 2) : array_reverse(preg_split('/@(?=[^@]*$)/', $name));
    if (count($parts) == 2) {
        foreach ($domains as $domain) {
            if (in_array(strtolower($parts[0]), array_filter([$domain['fqdn'], $domain['netbios']]))) {
                return [$parts[1], $domain['fqdn']];
            }
        }
        if (strtolower($parts[0]) == 'entra') {
            return [$parts[1], 'entra'];
        }
    }
    return [$name, ''];
}

class GroupMissing extends Exception
{
}

function group_members($link, $server, $name)
{
    $fqdn = domain_of($server);
    $base = $server['ldap_basedn'] ?? '';
    $userattr = strtolower($server['ldap_attr_user'] ?? 'samaccountname');
    $escaped = ldap_escape($name, '', LDAP_ESCAPE_FILTER);
    $groups = ldap_search_all($link, $base,
        "(&(|(objectClass=group)(objectClass=groupOfNames)(objectClass=posixGroup))(|(cn={$escaped})(sAMAccountName={$escaped})))",
        ['dn', 'cn', 'member', 'memberuid'], 2);
    if (empty($groups)) {
        throw new GroupMissing('group not found in the directory');
    }
    $group = $groups[0];
    $dn = $group['dn'];
    $members = [];
    try {
        /* Active Directory: nested membership in one query */
        $filter = '(&(objectClass=user)(memberOf:' . AD_IN_CHAIN . ':=' . ldap_escape($dn, '', LDAP_ESCAPE_FILTER) . '))';
        foreach (ldap_search_all($link, $base, $filter, [$userattr, 'userprincipalname']) as $entry) {
            if (($value = first_value($entry, $userattr)) !== null) {
                $members[] = strtolower($value);
            }
            /* the same person at Microsoft Entra ID */
            if (($value = first_value($entry, 'userprincipalname')) !== null && strpos($value, '@') !== false) {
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
    $members = array_map(fn($x) => strpos($x, '@') === false && $fqdn !== '' ? $x . '@' . $fqdn : $x, $members);
    $members = array_values(array_unique($members));
    sort($members);
    return ['name' => first_value($group, 'cn') ?? $name, 'dn' => $dn, 'members' => $members];
}

function used_groups($cnf)
{
    $result = $lists = [];
    /* single policies and security policies */
    foreach (['policies', 'security'] as $section) {
        if (!isset($cnf->OPNsense->Bergfried->$section)) {
            continue;
        }
        foreach ($cnf->OPNsense->Bergfried->$section->children() as $policy) {
            if ((string)$policy->enabled != '1') {
                continue;
            }
            $lists[] = (string)$policy->users;
        }
    }
    /* rules of the data loss prevention (os-bergfried-htmlfilter) */
    if (isset($cnf->OPNsense->BergfriedDlp->rules)) {
        foreach ($cnf->OPNsense->BergfriedDlp->rules->children() as $rule) {
            if ((string)$rule->enabled == '1') {
                $lists[] = (string)$rule->users;
                $lists[] = (string)$rule->users_exempt;
            }
        }
    }
    /* data volume */
    foreach (['quotas', 'times'] as $section) {
        foreach (isset($cnf->OPNsense->BergfriedQuota->$section) ? $cnf->OPNsense->BergfriedQuota->$section->children() : [] as $quota) {
            if ((string)$quota->enabled == '1') {
                $lists[] = (string)$quota->users;
                $lists[] = (string)$quota->exempt;
            }
        }
    }
    /* HTML filter and cloud services */
    foreach (['clients', 'clients_exempt', 'answer_clients', 'channel_clients'] as $field) {
        $lists[] = (string)($cnf->OPNsense->BergfriedHtmlFilter->$field ?? '');
    }
    if (isset($cnf->OPNsense->BergfriedCloud->rules)) {
        foreach ($cnf->OPNsense->BergfriedCloud->rules->children() as $rule) {
            $lists[] = (string)$rule->enabled == '1' ? (string)$rule->users : '';
        }
    }
    foreach (explode(',', implode(',', $lists)) as $entry) {
        if (strpos($entry, 'group:') === 0 && trim(substr($entry, 6)) !== '') {
            $result[strtolower(trim(substr($entry, 6)))] = trim(substr($entry, 6));
        }
    }
    return $result;
}

$mode = $argv[1] ?? 'sync';
$cnf = OPNsense\Core\Config::getInstance()->object();
$settings = $cnf->OPNsense->BergfriedIdentity ?? null;
if ($settings === null || (string)$settings->enabled != '1' || empty((string)$settings->ldap_server)) {
    if ($mode == 'sync') {
        @unlink(BASE_DIR . '/groups.json');
        @unlink(BASE_DIR . '/domains.json');
    }
    out(['status' => 'disabled']);
    exit(0);
}
/* in the order of the settings, the first one is the default for logons without a domain */
$servers = [];
$problems = [];
foreach (array_filter(explode(',', (string)$settings->ldap_server)) as $name) {
    $server = auth_get_authserver($name);
    if (empty($server) || strpos($server['type'] ?? '', 'ldap') !== 0) {
        $problems[] = "{$name}: LDAP server not found";
        continue;
    }
    $item = ['name' => $name, 'server' => $server, 'fqdn' => domain_of($server), 'link' => null];
    try {
        $item['link'] = ldap_open($server);
    } catch (Exception $e) {
        $problems[] = "{$name}: " . $e->getMessage();
    }
    $servers[] = $item;
}

if ($mode == 'list') {
    $names = [];
    foreach ($servers as $item) {
        if ($item['link'] === null) {
            continue;
        }
        try {
            $found = ldap_search_all($item['link'], $item['server']['ldap_basedn'] ?? '', '(|(objectClass=group)(objectClass=groupOfNames)(objectClass=posixGroup))', ['cn'], 5000);
        } catch (Exception $e) {
            $problems[] = $item['name'] . ': ' . $e->getMessage();
            continue;
        }
        foreach ($found as $entry) {
            if (($name = first_value($entry, 'cn')) !== null) {
                $names[] = count($servers) > 1 && $item['fqdn'] !== '' ? "{$name}@{$item['fqdn']}" : $name;
            }
        }
    }
    natcasesort($names);
    out(['status' => empty($names) && $problems ? 'error' : 'ok', 'groups' => array_values(array_unique($names)), 'message' => implode('; ', $problems)]);
    exit(0);
}

/* sync: keep the last known members when a directory can not be reached */
@mkdir(BASE_DIR, 0750, true);
$old = json_decode(@file_get_contents(BASE_DIR . '/domains.json') ?: '[]', true) ?: [];
$domains = [];
foreach ($servers as $item) {
    if ($item['fqdn'] === '') {
        continue;
    }
    $netbios = $item['link'] !== null ? netbios_of($item['link'], $item['fqdn']) : '';
    foreach ($netbios === '' ? $old : [] as $before) {
        if (($before['fqdn'] ?? '') == $item['fqdn']) {
            $netbios = $before['netbios'] ?? '';
        }
    }
    $domains[] = ['server' => $item['name'], 'fqdn' => $item['fqdn'], 'netbios' => $netbios];
}
$filename = BASE_DIR . '/groups.json';
$previous = json_decode(@file_get_contents($filename) ?: '{}', true) ?: [];
$groups = [];
foreach (used_groups($cnf) as $key => $name) {
    [$plain, $domain] = split_group($name, $domains);
    if ($domain === 'entra') {
        continue;
    }
    $found = null;
    $errors = [];
    foreach ($servers as $item) {
        if ($domain !== '' && $item['fqdn'] !== $domain) {
            continue;
        }
        try {
            if ($item['link'] === null) {
                throw new Exception("directory {$item['name']} not reachable");
            }
            $group = group_members($item['link'], $item['server'], $plain);
            $found = $found ?? ['name' => $domain !== '' ? $name : $group['name'], 'dn' => $group['dn'], 'members' => [], 'synced' => time()];
            $found['members'] = array_values(array_unique(array_merge($found['members'], $group['members'])));
        } catch (GroupMissing $e) {
            continue;
        } catch (Exception $e) {
            $errors[] = $e->getMessage();
            /* what this directory said the last time */
            $suffix = '@' . $item['fqdn'];
            $kept = array_filter($previous[$key]['members'] ?? [], fn($x) => $item['fqdn'] === '' || str_ends_with($x, $suffix) || count($servers) == 1);
            if ($kept) {
                $found = $found ?? array_merge($previous[$key], ['members' => []]);
                $found['members'] = array_values(array_unique(array_merge($found['members'], $kept)));
            }
        }
    }
    unset($found['error'], $found['missing']);
    if ($found === null) {
        $found = ['name' => $name, 'members' => []];
        if (!$errors) {
            $found['missing'] = true;
            $errors[] = 'group not found in the directory';
        }
    }
    if ($errors) {
        $found['error'] = implode('; ', $errors);
    }
    sort($found['members']);
    $groups[$key] = $found;
}
foreach (['groups.json' => $groups, 'domains.json' => $domains] as $name => $data) {
    file_put_contents(BASE_DIR . "/{$name}.tmp", json_encode($data));
    rename(BASE_DIR . "/{$name}.tmp", BASE_DIR . "/{$name}");
}
out(['status' => $problems ? 'error' : 'ok', 'groups' => count($groups), 'message' => implode('; ', $problems)]);
