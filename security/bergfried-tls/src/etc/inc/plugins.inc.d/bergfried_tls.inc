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
 * @return array|null compiled settings when TLS inspection is active
 */
function bergfried_tls_rules()
{
    $filename = '/var/db/bergfried/tls_rules.json';
    if (!is_file($filename)) {
        return null;
    }
    $rules = json_decode(file_get_contents($filename), true);
    if (!is_array($rules) || empty($rules['active']) || empty($rules['interfaces'])) {
        return null;
    }
    return $rules;
}

/**
 * redirect HTTPS (and HTTP) of the inspected networks to the intercept
 * listeners of the Squid plugin, block QUIC for them
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_tls_firewall($fw)
{
    $rules = bergfried_tls_rules();
    if ($rules === null || !preg_match('/^bergfried_tls_src$/', $rules['table'] ?? '')) {
        return;
    }
    if (!empty($rules['fail_open']) && is_file('/var/db/bergfried/tls_bypass')) {
        /* the web proxy does not answer (scripts/bergfried/lib/health.py), traffic may pass uninspected */
        return;
    }
    $fw->registerTable($rules['table'], true, $rules['table_file']);
    $table = '<' . $rules['table'] . '>';
    $ports = [['443', (string)$rules['https_port'], 'HTTPS']];
    if (!empty($rules['http'])) {
        $ports[] = ['80', (string)$rules['http_port'], 'HTTP'];
    }
    /* servers that are not decrypted for single users and devices (tls_exceptions.py): not to the web proxy */
    $exceptions = json_decode((string)@file_get_contents('/var/db/bergfried/tls_exceptions.json'), true);
    foreach (is_array($exceptions) ? ($exceptions['rules'] ?? []) : [] as $item) {
        foreach (['who', 'server'] as $name) {
            if (!preg_match('/^bergfried_tls_[ws][0-9a-f]{12}$/', $item[$name] ?? '')) {
                continue 2;
            }
        }
        foreach ($item as $name) {
            $fw->registerTable($name, true, "/var/db/bergfried/{$name}.txt");
        }
        foreach ($rules['interfaces'] as $intf) {
            $fw->registerDestinationNatRule(235, [
                'interface' => $intf, 'nordr' => true, 'ipprotocol' => 'inet46', 'protocol' => 'tcp', 'from' => "<{$item['who']}>", 'to' => "<{$item['server']}>",
                'to_port' => '443', 'natreflection' => 'disable', 'descr' => 'Bergfried TLS inspection: not decrypted for this user or device', '#ref' => 'ui/bergfried/tls',
            ]);
            /* after the policies: what they block stays blocked, and a strict rule set needs no rule of its own as with the web proxy */
            $fw->registerFilterRule(150100, [
                'type' => 'pass', 'interface' => $intf, 'ipprotocol' => 'inet46', 'protocol' => 'tcp', 'direction' => 'in', 'quick' => true, 'from' => "<{$item['who']}>",
                'to' => "<{$item['server']}>", 'to_port' => '443', 'statetype' => 'keep', 'descr' => 'Bergfried TLS inspection: not decrypted for this user or device',
                'label' => 'bergfried_tls_exception', '#ref' => 'ui/bergfried/tls',
            ], null, 'bergfried');
        }
    }
    foreach ($rules['interfaces'] as $intf) {
        foreach ($ports as $port) {
            if (!ctype_digit($port[1])) {
                continue;
            }
            foreach (['inet' => '127.0.0.1', 'inet6' => function_exists('bergfried_loopback6') ? bergfried_loopback6() : '::1'] as $proto => $target) {
                $fw->registerDestinationNatRule(250, [
                    'interface' => $intf,
                    'ipprotocol' => $proto,
                    'protocol' => 'tcp',
                    'from' => $table,
                    'to' => '(self)',
                    'to_not' => true,
                    'to_port' => $port[0],
                    'target' => $target,
                    'localport' => $port[1],
                    'natreflection' => 'disable',
                    'descr' => "Bergfried TLS inspection: {$port[2]} to web proxy",
                    '#ref' => 'ui/bergfried/tls',
                ]);
                /*
                 * not "rdr pass": that would go past every rule of the filter, also those that count.
                 * After quarantine and new devices, before the policies (150000), so a strict rule set needs no rule of its own.
                 *
                 * sloppy: when the first answer of the firewall is lost (netmap drops it while its queue is full), the kernel
                 * forgets the attempt and answers the next one with another sequence number. A strict state drops that,
                 * and the client waits for a minute. The own TCP stack checks the numbers anyway.
                 */
                $fw->registerFilterRule(149900, [
                    'type' => 'pass',
                    'interface' => $intf,
                    'ipprotocol' => $proto,
                    'protocol' => 'tcp',
                    'direction' => 'in',
                    'quick' => true,
                    'from' => $table,
                    'to' => $target,
                    'to_port' => $port[1],
                    'statetype' => 'sloppy',
                    'descr' => "Bergfried TLS inspection: {$port[2]} to web proxy",
                    'label' => 'bergfried_tls_proxy',
                    '#ref' => 'ui/bergfried/tls',
                ], null, 'bergfried');
            }
        }
        if (!empty($rules['block_quic'])) {
            /* browsers fall back to TCP, which the proxy sees */
            $fw->registerFilterRule(150000, [
                'type' => 'block',
                'interface' => $intf,
                'ipprotocol' => 'inet46',
                'protocol' => 'udp',
                'direction' => 'in',
                'quick' => true,
                'from' => $table,
                'to' => 'any',
                'to_port' => '443',
                'descr' => 'Bergfried TLS inspection: block QUIC',
                'label' => 'bergfried_tls_quic',
                '#ref' => 'ui/bergfried/tls',
            ], null, 'bergfried');
        }
    }
}

/**
 * refresh the categories that are never decrypted, once a day
 */
function bergfried_tls_cron()
{
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_tls update', '23', '4'];
    /* without exceptions it ends at once */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_tls exceptions', '*'];
    return $jobs;
}

/**
 * "Bergfried TLS inspection" as a service, so the HA sync applies it on the backup node
 */
function bergfried_tls_services()
{
    $services = [];
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    /* switched off on the other node of a cluster, but still active here: must be applied once more */
    if ((string)($cnf->OPNsense->BergfriedTls->enabled ?? '') == '1' || bergfried_tls_rules() !== null) {
        $services[] = [
            'description' => gettext('Bergfried TLS inspection'),
            'configd' => [
                'restart' => ['bergfried_tls reconfigure'],
                'start' => ['bergfried_tls reconfigure'],
            ],
            'nocheck' => true,
            'name' => 'bergfried_tls',
        ];
    }
    return $services;
}

function bergfried_tls_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried TLS inspection'),
        'section' => 'OPNsense.BergfriedTls',
        'id' => 'bergfried_tls',
        'services' => ['bergfried_tls'],
    ];
    return $result;
}
