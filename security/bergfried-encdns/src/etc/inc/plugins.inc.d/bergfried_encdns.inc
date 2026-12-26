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
 * @return \OPNsense\BergfriedEncDns\EncDns|null
 */
function bergfried_encdns_model()
{
    if (!class_exists('\OPNsense\BergfriedEncDns\EncDns')) {
        return null;
    }
    $mdl = new \OPNsense\BergfriedEncDns\EncDns();
    return (string)$mdl->enabled == '1' ? $mdl : null;
}

/**
 * "Encrypted DNS" as a service without a process of its own (Unbound answers):
 * the HA sync restarts it on the backup node, which applies the settings
 */
function bergfried_encdns_services()
{
    $services = [];
    /* switched off on the other node of a cluster, but still active here: must be applied once more */
    if (bergfried_encdns_model() === null && !is_file('/usr/local/etc/unbound.opnsense.d/bergfried_encdns.conf')) {
        return $services;
    }
    $services[] = [
        'description' => gettext('Encrypted DNS (DoT/DoH)'),
        'configd' => [
            'restart' => ['bergfried_encdns apply'],
            'start' => ['bergfried_encdns apply'],
        ],
        'nocheck' => true,
        'name' => 'bergfried_encdns',
    ];
    return $services;
}

/**
 * allow the enabled protocols to the firewall itself on the selected interfaces
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_encdns_firewall($fw)
{
    $mdl = bergfried_encdns_model();
    if ($mdl === null) {
        return;
    }
    $ports = [];
    if ((string)$mdl->dot == '1') {
        $ports[] = ['tcp', (string)$mdl->dot_port, 'DoT'];
    }
    if ((string)$mdl->doh == '1') {
        $ports[] = ['tcp', (string)$mdl->doh_port, 'DoH'];
    }
    foreach (array_filter(explode(',', (string)$mdl->interfaces)) as $interface) {
        foreach ($ports as list($protocol, $port, $name)) {
            $fw->registerFilterRule(
                140000,
                [
                    'type' => 'pass',
                    'interface' => $interface,
                    'ipprotocol' => 'inet46',
                    'protocol' => $protocol,
                    'to' => '(self)',
                    'to_port' => $port,
                    /* sloppy: see bergfried_waf.inc, a lost first answer must not cost a minute; UDP does not know it */
                    'statetype' => $protocol == 'tcp' ? 'sloppy' : 'keep',
                    'quick' => true,
                    'descr' => "Bergfried: encrypted DNS ({$name})",
                    '#ref' => 'ui/bergfried/encdns',
                ],
                null,
                'bergfried'
            );
        }
    }
}

/**
 * HA: synchronise the encrypted DNS settings, the certificate comes with the core "certs" section;
 * the service "bergfried_encdns" applies them on the backup node
 */
function bergfried_encdns_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried encrypted DNS (DoT/DoH)'),
        'section' => 'OPNsense.BergfriedEncDns',
        'id' => 'bergfried_encdns',
        'services' => ['bergfried_encdns'],
    ];
    return $result;
}

/**
 * With "All" interfaces (the default of OPNsense) Unbound runs with
 * interface-automatic and then ignores every other "interface" line, also the
 * ones of Bergfried: list the ports, so that it opens them. Without
 * interface-automatic Unbound does not look at this option.
 * Runs before Unbound starts, so a changed port of Unbound is followed.
 */
if (!function_exists('bergfried_unbound_ports')) {
    function bergfried_unbound_ports($folder = '/usr/local/etc/unbound.opnsense.d')
    {
        $ports = [];
        foreach (['bergfried_dnsdist', 'bergfried_encdns'] as $name) {
            if (preg_match_all('/^\s*interface:\s*\S+@(\d+)/m', (string)@file_get_contents("{$folder}/{$name}.conf"), $found)) {
                $ports = array_merge($ports, $found[1]);
            }
        }
        $filename = "{$folder}/bergfried_ports.conf";
        if (empty($ports)) {
            @unlink($filename);
            return;
        }
        $config = \OPNsense\Core\Config::getInstance()->object();
        $own = (string)($config->OPNsense->unboundplus->general->port ?? '');
        array_unshift($ports, $own !== '' ? $own : '53');
        $content = "# AUTO GENERATED by Bergfried, DO NOT EDIT\nserver:\n  interface-automatic-ports: \"" . implode(' ', array_unique($ports)) . "\"\n";
        if (@file_get_contents($filename) !== $content) {
            file_put_contents("{$filename}.tmp", $content);
            chmod("{$filename}.tmp", 0644);
            rename("{$filename}.tmp", $filename);
        }
    }
}

function bergfried_encdns_configure()
{
    return array_fill_keys(['bootup', 'dns', 'local', 'newwanip', 'unbound_start'], ['bergfried_encdns_ports']);
}

function bergfried_encdns_ports()
{
    bergfried_unbound_ports();
}
