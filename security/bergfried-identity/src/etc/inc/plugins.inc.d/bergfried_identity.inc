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

function bergfried_identity_enabled()
{
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    return isset($cnf->OPNsense->BergfriedIdentity) && (string)$cnf->OPNsense->BergfriedIdentity->enabled == '1';
}

/**
 * every minute: expire sessions and catch up changes held back;
 * group membership as configured
 */
function bergfried_identity_cron()
{
    $jobs = [];
    if ((string)(\OPNsense\Core\Config::getInstance()->object()->OPNsense->BergfriedIdentity->wazuh_enabled ?? '') == '1' || is_file('/var/db/bergfried/endpoint.json')) {
        /* state of the computers; switched off: forgotten with the next run */
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_identity endpointrun', '*/5'];
    }
    if ((string)(\OPNsense\Core\Config::getInstance()->object()->OPNsense->BergfriedIdentity->m365_enabled ?? '') == '1') {
        /* shared files in Microsoft 365, also without the user identification */
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_identity m365run', '37'];
    }
    if ((string)(\OPNsense\Core\Config::getInstance()->object()->OPNsense->BergfriedIdentity->google_enabled ?? '') == '1') {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_identity googlerun', '47'];
    }
    if (!bergfried_identity_enabled()) {
        return $jobs;
    }
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_identity process', '*'];
    $minutes = max(1, (int)(string)\OPNsense\Core\Config::getInstance()->object()->OPNsense->BergfriedIdentity->group_refresh);
    if ($minutes < 60) {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_identity groups', "*/{$minutes}"];
    } else {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_identity groups', '7', '*/' . max(1, intdiv($minutes, 60))];
    }
    return $jobs;
}

/**
 * HA: settings only. The agents report to both nodes, so each one knows the logged on users.
 */
function bergfried_identity_services()
{
    $services = [];
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    /* switched off on the other node of a cluster, but still active here: must be applied once more */
    $state = json_decode((string)@file_get_contents('/usr/local/etc/bergfried/identity.json'), true);
    if ((string)($cnf->OPNsense->BergfriedIdentity->enabled ?? '') == '1' || strpos(json_encode($state), '"enabled":"1"') !== false) {
        $commands = ['template reload OPNsense/BergfriedIdentity', 'bergfried apply'];
        $services[] = [
            'description' => gettext('Bergfried users and groups'),
            'configd' => ['restart' => $commands, 'start' => $commands],
            'nocheck' => true,
            'name' => 'bergfried_identity',
        ];
    }
    return $services;
}

function bergfried_identity_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried users (Active Directory)'),
        'section' => 'OPNsense.BergfriedIdentity',
        'id' => 'bergfried_identity',
        'services' => ['bergfried_identity'],
    ];
    return $result;
}
