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
 * @return array|null settings of the redirection when the service is meant to run
 */
function bergfried_waf_rules()
{
    $rules = json_decode((string)@file_get_contents('/var/db/bergfried-waf/rules.json'), true);
    return is_array($rules) && !empty($rules['active']) && !empty($rules['interfaces']) ? $rules : null;
}

/**
 * send HTTPS and HTTP of the public addresses to the web application firewall.
 * Before the port forwards of the administrator (600), which apply again without us.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_waf_firewall($fw)
{
    $rules = bergfried_waf_rules();
    if ($rules === null || (!empty($rules['fail_open']) && is_file('/var/db/bergfried-waf/bypass'))) {
        return;
    }
    $public = array_filter($rules['interfaces'], fn($x) => preg_match('/^(wan|lan|opt\d+)$/', $x));
    $internal = array_filter($rules['internal'] ?? [], fn($x) => preg_match('/^(wan|lan|opt\d+)$/', $x));
    foreach (array_unique(array_merge($public, $internal)) as $intf) {
        foreach ([['443', $rules['https_port'], 'HTTPS'], ['80', $rules['http_port'], 'HTTP']] as $port) {
            foreach (['inet' => '127.0.0.1', 'inet6' => function_exists('bergfried_loopback6') ? bergfried_loopback6() : '::1'] as $proto => $target) {
                foreach (in_array($intf, $public) ? [$intf] : $public as $address) {
                    $fw->registerDestinationNatRule(250, [
                        'interface' => $intf,
                        'ipprotocol' => $proto,
                        'protocol' => 'tcp',
                        'from' => 'any',
                        'to' => $address . 'ip',
                        'to_port' => $port[0],
                        'target' => $target,
                        'localport' => (string)(int)$port[1],
                        'natreflection' => 'disable',
                        'descr' => "Bergfried web application firewall: {$port[2]}",
                        '#ref' => 'ui/bergfried/waf',
                    ]);
                }
                /* after all rules of the administrator, whatever they block stays blocked */
                $fw->registerFilterRule(500000, [
                    'type' => 'pass',
                    'interface' => $intf,
                    'ipprotocol' => $proto,
                    'protocol' => 'tcp',
                    'direction' => 'in',
                    'quick' => true,
                    /*
                     * sloppy, as with TLS inspection: when the first answer of the firewall is lost (netmap drops it while
                     * its queue is full), the kernel answers the next attempt with another sequence number. A strict state
                     * drops that, and the visitor waits for a minute. The own TCP stack checks the numbers anyway.
                     */
                    'statetype' => 'sloppy',
                    'from' => 'any',
                    'to' => $target,
                    'to_port' => (string)(int)$port[1],
                    'descr' => "Bergfried web application firewall: {$port[2]}",
                    'label' => 'bergfried_waf',
                    '#ref' => 'ui/bergfried/waf',
                ], null, 'bergfried');
            }
        }
    }
}

/**
 * renewed certificates, once an hour
 */
function bergfried_waf_cron()
{
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_waf renew', '53'];
    return $jobs;
}

function bergfried_waf_services()
{
    $services = [];
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    /* switched off on the other node of a cluster, but still active here: must be applied once more */
    if ((string)($cnf->OPNsense->BergfriedWaf->enabled ?? '') == '1' || bergfried_waf_rules() !== null) {
        $services[] = [
            'description' => gettext('Bergfried web application firewall'),
            'configd' => [
                'restart' => ['bergfried_waf restart'],
                'start' => ['bergfried_waf start'],
                'stop' => ['bergfried_waf stop'],
            ],
            'name' => 'bergfried_wafd',
            'pidfile' => '/var/run/bergfried_wafd.pid',
        ];
    }
    return $services;
}

function bergfried_waf_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried web application firewall'),
        'section' => 'OPNsense.BergfriedWaf',
        'id' => 'bergfried_waf',
        'services' => ['bergfried_wafd'],
    ];
    return $result;
}
