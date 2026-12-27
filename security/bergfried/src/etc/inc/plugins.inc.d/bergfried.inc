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

/**
 * network address of an interface address, e.g. 192.0.2.10/24 -> 192.0.2.0/24
 * @param string $address
 * @param int $bits
 * @return string|null
 */
function bergfried_network($address, $bits)
{
    $packed = @inet_pton($address);
    if ($packed === false) {
        return null;
    }
    $length = strlen($packed) * 8;
    $bits = max(0, min((int)$bits, $length));
    $mask = '';
    for ($i = 0; $i < strlen($packed); $i++) {
        $take = max(0, min(8, $bits - $i * 8));
        $mask .= chr($take == 0 ? 0 : (0xff << (8 - $take)) & 0xff);
    }
    return inet_ntop($packed & $mask) . '/' . $bits;
}

/**
 * Where redirected IPv6 connections go to. FreeBSD drops packets from the network whose destination was changed to ::1
 * ("violated scope rules"), an address of our own on lo0 works. The services listen on both.
 * @return string
 */
function bergfried_loopback6()
{
    $address = 'fd62:6572:6766::1';
    exec('/sbin/ifconfig lo0 inet6 2>/dev/null', $lines, $code);
    if ($code == 0 && strpos(implode("\n", $lines), $address . ' ') === false) {
        exec('/sbin/ifconfig lo0 inet6 ' . $address . ' prefixlen 128 alias 2>/dev/null');
    }
    return $address;
}

/**
 * own networks and gateways that Bergfried policies must never match
 * @param \OPNsense\Firewall\Plugin $fw
 * @return array
 */
function bergfried_own_networks($fw)
{
    $result = [];
    foreach ($fw->getInterfaceMapping() as $intf) {
        foreach (['ipv4', 'ipv6'] as $family) {
            foreach ($intf['ifconfig'][$family] ?? [] as $addr) {
                if (empty($addr['ipaddr']) || !isset($addr['subnetbits']) || !empty($addr['link-local'])) {
                    continue;
                }
                $net = bergfried_network($addr['ipaddr'], $addr['subnetbits']);
                if ($net !== null && strpos($net, 'fe80:') !== 0) {
                    $result[$net] = true;
                }
            }
        }
        foreach (['gateway', 'gatewayv6'] as $gwkey) {
            $gateway = explode('%', (string)($intf[$gwkey] ?? ''))[0];
            if (!empty($gateway) && @inet_pton($gateway) !== false) {
                $result[$gateway . (strpos($gateway, ':') !== false ? '/128' : '/32')] = true;
            }
        }
    }
    /* link-local IPv6 is never a remote network */
    $result['fe80::/10'] = true;
    return array_keys($result);
}

/**
 * register the compiled Bergfried policies with pf on every filter reload,
 * see scripts/bergfried/lib/backends/pf.py for the producer side
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_enforce_firewall($fw)
{
    $filename = '/var/db/bergfried/enforce.json';
    if (!is_file($filename)) {
        return;
    }
    $rules = json_decode(file_get_contents($filename), true);
    if (!is_array($rules) || empty($rules['active']) || empty($rules['interfaces'])) {
        return;
    }
    if ($rules['exclude_table'] != 'bergfried_enf_excl' || $rules['doh_table'] != 'bergfried_enf_doh') {
        return;
    }
    $fw->registerTable($rules['exclude_table'], true, $rules['exclude_file']);
    $excl = '<' . $rules['exclude_table'] . '>';
    $doh = !empty($rules['doh_ips']);
    if ($doh) {
        $fw->registerTable($rules['doh_table'], true, $rules['doh_file']);
    }
    $port = (string)(int)($rules['redirect_port'] ?? 53);
    $redirect_self = !empty($rules['redirect_self']);
    if ($port != '53') {
        /* HTTPS record filter of os-bergfried-dnsdist: never redirect DNS into a listener that is not there */
        exec('/bin/pgrep -x dnsdist', $out, $rc);
        if ($rc != 0) {
            $port = '53';
            $redirect_self = false;
        }
    }
    if (!empty($rules['redirect_dns'])) {
        /* public servers also listen on other ports; inside, 5353 is the discovery of printers and speakers */
        $file = dirname($filename) . '/enforce_inside.txt';
        @file_put_contents($file, implode("\n", array_filter(array_unique(array_merge(
            ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '224.0.0.0/4', 'fc00::/7', 'ff00::/8'],
            bergfried_own_networks($fw)
        )), fn($x) => !str_ends_with($x, '/0'))) . "\n");
        $fw->registerTable('bergfried_enf_inside', true, $file);
    }
    $ref = 'ui/bergfried/#enforce';
    foreach ($rules['interfaces'] as $intf) {
        if (!empty($rules['redirect_dns'])) {
            /* plain DNS to any other server ends up at the own resolver */
            foreach (['inet' => '127.0.0.1', 'inet6' => bergfried_loopback6()] as $proto => $target) {
                $nat = [
                    'interface' => $intf,
                    'pass' => 'pass',
                    'ipprotocol' => $proto,
                    'protocol' => 'tcp/udp',
                    'from' => $excl,
                    'from_not' => true,
                    'to' => '(self)',
                    'to_not' => true,
                    'to_port' => '53',
                    'target' => $target,
                    'localport' => $port,
                    'natreflection' => 'disable',
                    'descr' => 'Bergfried DNS enforcement: redirect DNS',
                    '#ref' => $ref,
                ];
                if ($redirect_self) {
                    /* queries to this firewall pass the HTTPS record filter too */
                    $nat['to'] = 'any';
                    $nat['to_not'] = false;
                }
                $fw->registerDestinationNatRule(240, $nat);
            }
        }
        $blocks = [];
        foreach (!empty($rules['redirect_dns']) ? ['5353', '9953'] : [] as $other) {
            /* OpenDNS and Quad9 */
            $blocks[] = ['label' => 'bergfried_enf_ports', 'to' => '<bergfried_enf_inside>', 'to_not' => true, 'port' => $other, 'proto' => 'tcp/udp',
                'descr' => 'Bergfried DNS enforcement: block DNS on other ports'];
        }
        if (!empty($rules['block_dot'])) {
            $blocks[] = ['label' => 'bergfried_enf_dot', 'to' => '(self)', 'to_not' => true, 'port' => '853', 'proto' => 'tcp/udp',
                'descr' => 'Bergfried DNS enforcement: block DNS over TLS/QUIC'];
        }
        if ($doh) {
            bergfried_not_to_proxy($fw, ['interface' => $intf, 'from' => $excl, 'from_not' => true, 'to' => '<' . $rules['doh_table'] . '>'], ['443']);
            $blocks[] = ['label' => 'bergfried_enf_doh', 'to' => '<' . $rules['doh_table'] . '>', 'to_not' => false, 'port' => '443',
                'proto' => 'tcp/udp', 'descr' => 'Bergfried DNS enforcement: block DNS over HTTPS servers'];
        }
        if (!empty($rules['block_quic'])) {
            $blocks[] = ['label' => 'bergfried_enf_quic', 'to' => '(self)', 'to_not' => true, 'port' => '443', 'proto' => 'udp',
                'descr' => 'Bergfried DNS enforcement: block QUIC'];
        }
        foreach ($blocks as $block) {
            $fw->registerFilterRule(149000, [
                /* reject: clients fall back at once instead of waiting for a timeout */
                'type' => 'reject',
                'interface' => $intf,
                'ipprotocol' => 'inet46',
                'protocol' => $block['proto'],
                'direction' => 'in',
                'quick' => true,
                'log' => true,
                'from' => $excl,
                'from_not' => true,
                'to' => $block['to'],
                'to_not' => $block['to_not'],
                'to_port' => $block['port'],
                'descr' => $block['descr'],
                'label' => $block['label'],
                '#ref' => $ref,
            ], null, 'bergfried');
        }
    }
}

/**
 * Web traffic of inspected networks is redirected to the web proxy (os-bergfried-tls), and pf translates before it filters: a rule that blocks
 * would only see the address of the proxy. What a rule blocks is therefore not redirected, but goes to this rule.
 * @param array $conf interface, ipprotocol, from, to and so on
 * @param array $ports
 */
function bergfried_not_to_proxy($fw, $conf, $ports = ['80', '443'])
{
    foreach ($ports as $port) {
        $fw->registerDestinationNatRule(230, array_filter($conf, fn($x) => $x !== null && $x !== '') + [
            'nordr' => true, 'ipprotocol' => 'inet46', 'protocol' => 'tcp', 'to' => 'any', 'to_port' => $port, 'natreflection' => 'disable',
            'descr' => 'Bergfried: blocked, not to the web proxy',
        ]);
    }
}

/**
 * devices that wait for an approval (lib/devices.py)
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_newdevices_firewall($fw)
{
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    $d = $cnf->OPNsense->Bergfried->devices ?? null;
    if ($d === null || (string)$cnf->OPNsense->Bergfried->general->enabled != '1' || (string)$d->enabled != '1') {
        return;
    }
    $mode = (string)$d->approval;
    if (!in_array($mode, ['internet', 'none']) || (string)$d->approval_interfaces === '') {
        return;
    }
    $file = '/var/db/bergfried/newdevices.txt';
    if (!is_file($file)) {
        @touch($file);
    }
    $fw->registerTable('bergfried_newdevices', true, $file);
    /* everything, or this firewall, all private networks and what else is connected here (public IPv6 addresses) */
    $targets = $mode == 'none' ? ['any'] : array_unique(array_merge(
        ['(self)', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'],
        array_filter(bergfried_own_networks($fw), fn($x) => strpos($x, 'fe80:') !== 0 && !str_ends_with($x, '/0'))
    ));
    foreach (explode(',', (string)$d->approval_interfaces) as $intf) {
        bergfried_not_to_proxy($fw, ['interface' => $intf, 'from' => '<bergfried_newdevices>']);
        $fw->registerFilterRule(147010, [
            'type' => 'pass', 'interface' => $intf, 'ipprotocol' => 'inet46', 'protocol' => 'tcp/udp',
            'direction' => 'in', 'quick' => true, 'from' => '<bergfried_newdevices>', 'to' => '(self)',
            'to_port' => '53', 'descr' => 'Bergfried new devices: DNS', 'label' => 'bergfried_newdevices_dns',
            '#ref' => 'ui/bergfried/overview',
        ], null, 'bergfried');
        foreach ($targets as $target) {
            $proto = strpos($target, '::') !== false ? 'inet6' : (strpos($target, '/') !== false ? 'inet' : 'inet46');
            $fw->registerFilterRule(147011, [
                'type' => 'block', 'interface' => $intf, 'ipprotocol' => $proto, 'direction' => 'in',
                'quick' => true, 'log' => true, 'from' => '<bergfried_newdevices>', 'to' => $target,
                'descr' => 'Bergfried new devices', 'label' => 'bergfried_newdevices', '#ref' => 'ui/bergfried/overview',
            ], null, 'bergfried');
        }
    }
}

/**
 * quarantine: hosts isolated by the event log (lib/quarantine.py)
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_quarantine_firewall($fw)
{
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    if (!isset($cnf->OPNsense->Bergfried->quarantine) || (string)$cnf->OPNsense->Bergfried->general->enabled != '1') {
        return;
    }
    $q = $cnf->OPNsense->Bergfried->quarantine;
    if ((string)$q->enabled != '1' || (string)$q->interfaces === '') {
        return;
    }
    $file = '/var/db/bergfried/quarantine.txt';
    if (!is_file($file)) {
        @touch($file);
    }
    $fw->registerTable('bergfried_quarantine', true, $file);
    foreach (explode(',', (string)$q->interfaces) as $intf) {
        bergfried_not_to_proxy($fw, ['interface' => $intf, 'from' => '<bergfried_quarantine>']);
        /* DNS to the firewall still works, so the user sees what happens instead of a dead network */
        $fw->registerFilterRule(147000, [
            'type' => 'pass', 'interface' => $intf, 'ipprotocol' => 'inet46', 'protocol' => 'tcp/udp',
            'direction' => 'in', 'quick' => true, 'from' => '<bergfried_quarantine>', 'to' => '(self)',
            'to_port' => '53', 'descr' => 'Bergfried quarantine: DNS', 'label' => 'bergfried_quarantine_dns',
            '#ref' => 'ui/bergfried/#threat',
        ], null, 'bergfried');
        $fw->registerFilterRule(147001, [
            'type' => 'block', 'interface' => $intf, 'ipprotocol' => 'inet46', 'direction' => 'in',
            'quick' => true, 'log' => true, 'from' => '<bergfried_quarantine>', 'to' => 'any',
            'descr' => 'Bergfried quarantine', 'label' => 'bergfried_quarantine', '#ref' => 'ui/bergfried/#threat',
        ], null, 'bergfried');
    }
}

/**
 * data volume (lib/quota.py): the rules are in the anchor, they stay over reloads and are only loaded there
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_quota_firewall($fw)
{
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    if ((string)($cnf->OPNsense->Bergfried->general->enabled ?? '') == '1' && (string)($cnf->OPNsense->BergfriedQuota->enabled ?? '') == '1') {
        /* who has no volume left sees a page that says why, before anything goes to the web proxy */
        foreach (['over', 'near'] as $name) {
            $file = "/var/db/bergfried/quota_{$name}.txt";
            if (!is_file($file)) {
                @touch($file);
            }
            $fw->registerTable("bergfried_{$name}", true, $file);
        }
        bergfried_not_to_proxy($fw, ['from' => '<bergfried_over>', 'to' => '<bergfried_near>', 'to_not' => true]);
        foreach (['inet' => '127.0.0.1', 'inet6' => 'fd62:6572:6766::1'] as $family => $target) {
            $fw->registerDestinationNatRule(1, [
                'pass' => 'pass', 'ipprotocol' => $family, 'protocol' => 'tcp', 'from' => '<bergfried_over>', 'to' => '<bergfried_near>', 'to_not' => true,
                'to_port' => '80', 'target' => $target, 'localport' => '8099', 'natreflection' => 'disable', 'descr' => 'Bergfried data volume: notice',
                '#ref' => 'ui/bergfried/quota',
            ]);
        }
        $fw->registerAnchor('bergfried_quota', 'fw', 0, 'head');
    }
}

function bergfried_firewall($fw)
{
    bergfried_quota_firewall($fw);
    bergfried_enforce_firewall($fw);
    bergfried_quarantine_firewall($fw);
    bergfried_newdevices_firewall($fw);
    $filename = '/var/db/bergfried/pf_rules.json';
    if (!is_file($filename)) {
        return;
    }
    $compiled = json_decode(file_get_contents($filename), true);
    if (!is_array($compiled) || empty($compiled['rules'])) {
        return;
    }
    $protect = !empty($compiled['protect_local']);
    $excludes = $protect ? bergfried_own_networks($fw) : [];
    /* also used by "configctl bergfried update" between reloads */
    $exclude_file = $compiled['exclude_file'] ?? '/var/db/bergfried/exclude.txt';
    @file_put_contents($exclude_file, implode("\n", $excludes) . "\n");

    /* addresses of logged on users and groups (os-bergfried-identity), replaced live */
    foreach ($compiled['source_tables'] ?? [] as $source) {
        if (!empty($source['table']) && preg_match('/^bergfried_u_[a-f0-9]{16}$/', $source['table'])) {
            $fw->registerTable($source['table'], true, $source['file']);
        }
    }
    $priority = (int)($compiled['priority'] ?? 150000);
    foreach ($compiled['rules'] as $item) {
        if (
            empty($item['table']) || !preg_match('/^bergfried_[a-f0-9]{1,16}$/', $item['table']) ||
            empty($item['rule']) || !is_array($item['rule']) || empty($item['file']) || empty($item['pf_file'])
        ) {
            continue;
        }
        $entries = is_file($item['file']) ? file($item['file'], FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
        foreach ($excludes as $exclude) {
            $entries[] = '!' . $exclude;
        }
        @file_put_contents($item['pf_file'], implode("\n", $entries) . "\n");
        $fw->registerTable($item['table'], true, $item['pf_file']);
        if (in_array($item['rule']['type'] ?? '', ['block', 'reject']) && ($item['rule']['to'] ?? '') === "<{$item['table']}>") {
            bergfried_not_to_proxy($fw, array_intersect_key($item['rule'], array_flip(['interface', 'ipprotocol', 'from', 'to'])));
        }
        /* the table name as label: the event log maps log lines back to the policy */
        $fw->registerFilterRule($priority, array_merge($item['rule'], ['label' => $item['table']]), null, 'bergfried');
    }
}

function bergfried_configure()
{
    return ['newwanip' => ['bergfried_newaddress']];
}

/**
 * The provider gave a new IPv6 prefix: the networks in the rules of the
 * policies, for the DNS and for the intrusion prevention are others now
 */
function bergfried_newaddress()
{
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    if ((string)($cnf->OPNsense->Bergfried->general->enabled ?? '') != '1') {
        return;
    }
    foreach ($cnf->interfaces->children() as $intf) {
        $address = (string)$intf->ipaddrv6;
        if ($address !== '' && strpos($address, ':') === false) {
            configd_run('bergfried identity', true);
            return;
        }
    }
}

/**
 * a minute of its own for every firewall, otherwise all of them ask the servers of the lists at the same moment
 * @param int $number of the job, so that several jobs do not start together
 */
function bergfried_minute($number)
{
    return (string)((crc32((string)@file_get_contents('/etc/hostid')) + $number) % 60);
}

/**
 * refresh provider data and tables hourly, compilation itself happens on apply
 */
function bergfried_cron()
{
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried update', bergfried_minute(17)];
    /* suspicious behaviour in the DNS log, reports by mail */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried behavior', '41'];
    /* devices in the internal networks */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried devices', '*'];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried mail scheduled', '7', '6'];
    /* event log and quarantine */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried collect', '*'];
    /* always: OPNsense writes its jobs again after a start or an update, not when a setting changes. Without work they end at once */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried centralfetch', '*'];
    /* addresses of applications (gateway and bandwidth per application) */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried learn', '*'];
    /* same times as OPNsense uses for scheduled firewall rules */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried schedule', '1,16,31,46'];
    return $jobs;
}

/**
 * "Bergfried policies" as a service: HA sync restarts it on the backup node,
 * which renders, compiles and reloads everything
 */
function bergfried_services()
{
    $services = [];
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    $status = json_decode((string)@file_get_contents('/var/db/bergfried/status.json'), true);
    /* switched off on the other node of a cluster, but still active here: must be applied once more */
    if ((string)($cnf->OPNsense->Bergfried->general->enabled ?? '') == '1' || !empty($status['enabled'])) {
        $services[] = [
            'description' => gettext('Bergfried policies'),
            'configd' => [
                'restart' => ['bergfried apply'],
                'start' => ['bergfried apply'],
            ],
            'nocheck' => true,
            'name' => 'bergfried',
        ];
    }
    return $services;
}

/**
 * HA: synchronise policies, objects and settings of Bergfried
 */
function bergfried_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried policies'),
        'section' => 'OPNsense.Bergfried',
        'id' => 'bergfried',
        'services' => ['bergfried'],
    ];
    $result[] = [
        'description' => gettext('Bergfried central management'),
        'section' => 'OPNsense.BergfriedCentral',
        'id' => 'bergfried_central',
        'services' => ['bergfried'],
    ];
    $result[] = [
        'description' => gettext('Bergfried data volume'),
        'section' => 'OPNsense.BergfriedQuota',
        'id' => 'bergfried_quota',
        'services' => ['bergfried'],
    ];
    return $result;
}
