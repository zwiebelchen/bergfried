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
 * @return bool dnsdist is needed (os-bergfried-dnsdist renders rc.conf.d from the settings)
 */
function bergfried_dnsdist_enabled()
{
    return strpos((string)@file_get_contents('/etc/rc.conf.d/dnsdist'), 'YES') !== false;
}

function bergfried_dnsdist_services()
{
    $services = [];
    if (!bergfried_dnsdist_enabled()) {
        return $services;
    }
    $services[] = [
        'description' => gettext('dnsdist (DoQ/DoH3, ECH filter)'),
        'configd' => [
            'restart' => ['bergfried_dnsdist apply'],
            'start' => ['bergfried_dnsdist apply'],
            'stop' => ['bergfried_dnsdist stop'],
        ],
        'pidfile' => '/var/run/dnsdist.pid',
        'name' => 'dnsdist',
    ];
    return $services;
}

/**
 * DoQ and DoH3 from the clients go to the local listeners of dnsdist
 * (Unbound already holds the UDP side of the DoT/DoH ports)
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_dnsdist_firewall($fw)
{
    if (!bergfried_dnsdist_enabled()) {
        return;
    }
    /* Unbound believes the client address that is written there, only dnsdist on this firewall may use it */
    $fw->registerFilterRule(
        100000,
        [
            'type' => 'block',
            'ipprotocol' => 'inet46',
            'protocol' => 'tcp/udp',
            'direction' => 'in',
            'to' => '(self)',
            'to_port' => '5354',
            'quick' => true,
            'descr' => 'Bergfried: port between dnsdist and Unbound',
            '#ref' => 'ui/bergfried/encdns',
        ],
        null,
        'bergfried'
    );
    if (!class_exists('\OPNsense\BergfriedEncDns\EncDns')) {
        return;
    }
    $mdl = new \OPNsense\BergfriedEncDns\EncDns();
    if ((string)$mdl->enabled != '1') {
        return;
    }
    $ports = [];
    if ((string)$mdl->doq == '1') {
        $ports[] = [(string)$mdl->doq_port, '5358', 'DoQ'];
    }
    if ((string)$mdl->doh == '1' && (string)$mdl->doh3 == '1') {
        $ports[] = [(string)$mdl->doh_port, '5359', 'DoH3'];
    }
    foreach (array_filter(explode(',', (string)$mdl->interfaces)) as $interface) {
        foreach ($ports as list($port, $local, $name)) {
            foreach (['inet' => '127.0.0.1', 'inet6' => function_exists('bergfried_loopback6') ? bergfried_loopback6() : '::1'] as $proto => $target) {
                $fw->registerDestinationNatRule(250, [
                    'interface' => $interface,
                    'pass' => 'pass',
                    'ipprotocol' => $proto,
                    'protocol' => 'udp',
                    'to' => '(self)',
                    'to_port' => $port,
                    'target' => $target,
                    'localport' => $local,
                    'natreflection' => 'disable',
                    'descr' => "Bergfried: encrypted DNS ({$name})",
                    '#ref' => 'ui/bergfried/encdns',
                ]);
            }
        }
    }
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

function bergfried_dnsdist_configure()
{
    return array_fill_keys(['bootup', 'dns', 'local', 'newwanip', 'unbound_start'], ['bergfried_dnsdist_ports']);
}

function bergfried_dnsdist_ports()
{
    bergfried_unbound_ports();
}
