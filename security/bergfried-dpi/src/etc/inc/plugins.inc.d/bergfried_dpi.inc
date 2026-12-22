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
 * @return bool deep packet inspection enabled
 */
function bergfried_dpi_enabled()
{
    if (!class_exists('\OPNsense\BergfriedDpi\Dpi')) {
        return false;
    }
    return (string)(new \OPNsense\BergfriedDpi\Dpi())->enabled == '1';
}

function bergfried_dpi_services()
{
    $services = [];
    if (!bergfried_dpi_enabled() || !is_file('/etc/rc.conf.d/bergfried_dpid')) {
        return $services;
    }
    if (strpos(file_get_contents('/etc/rc.conf.d/bergfried_dpid'), 'YES') === false) {
        /* no policy uses protocol selectors, the daemon does not run */
        return $services;
    }
    $services[] = [
        'description' => gettext('Bergfried deep packet inspection (nDPI)'),
        'configd' => [
            'restart' => ['bergfried_dpi restart'],
            'start' => ['bergfried_dpi start'],
            'stop' => ['bergfried_dpi stop'],
        ],
        'name' => 'bergfried_dpid',
        'pidfile' => '/var/run/bergfried_dpid.pid',
    ];
    return $services;
}

/**
 * register the tables filled by bergfried-dpid and their block rules.
 * The tables are reloaded with the filter, so their current entries are
 * saved first and loaded again.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_dpi_firewall($fw)
{
    $filename = '/var/db/bergfried/dpi_rules.json';
    if (!is_file($filename)) {
        return;
    }
    $compiled = json_decode(file_get_contents($filename), true);
    if (!is_array($compiled) || empty($compiled['rules'])) {
        return;
    }
    $table_dir = $compiled['table_dir'] ?? '/var/db/bergfried/dpi';
    @mkdir($table_dir, 0750, true);
    $priority = (int)($compiled['priority'] ?? 150000);
    foreach ($compiled['rules'] as $item) {
        if (
            empty($item['table']) || !preg_match('/^bergfried_dpi_[a-f0-9]{16}$/', $item['table']) ||
            empty($item['rule']) || !is_array($item['rule'])
        ) {
            continue;
        }
        $file = $table_dir . '/' . $item['table'] . '.txt';
        $current = [];
        exec('/sbin/pfctl -t ' . escapeshellarg($item['table']) . ' -T show 2>/dev/null', $current);
        @file_put_contents($file, implode("\n", array_map('trim', $current)) . "\n");
        $fw->registerTable($item['table'], true, $file);
        $fw->registerFilterRule($priority, array_merge($item['rule'], ['label' => $item['table']]), null, 'bergfried');
    }
}

/**
 * HA: synchronise the settings, the Bergfried policies service applies them
 */
function bergfried_dpi_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried deep packet inspection'),
        'section' => 'OPNsense.BergfriedDpi',
        'id' => 'bergfried_dpi',
        'services' => ['bergfried'],
    ];
    return $result;
}
