<?php

/**
 *    Copyright (C) 2026 zwiebelchen
 *
 *    All rights reserved.
 *
 *    Redistribution and use in source and binary forms, with or without
 *    modification, are permitted provided that the following conditions are met:
 *
 *    1. Redistributions of source code must retain the above copyright notice,
 *       this list of conditions and the following disclaimer.
 *
 *    2. Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or other materials provided with the distribution.
 *
 *    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 *    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 *    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 *    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 *    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *    POSSIBILITY OF SUCH DAMAGE.
 *
 */

function geoblock_cron()
{
    $jobs = [];
    /* runs hourly, the script itself only downloads when due (24h minimum) and does nothing when disabled */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d geoblock update', '23'];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d geoblock collect', '*/5'];
    return $jobs;
}

/**
 * as a service, so the HA sync loads the country lists on the backup node
 */
function geoblock_services()
{
    $services = [];
    if (isset(\OPNsense\Core\Config::getInstance()->object()->OPNsense->GeoBlock)) {
        /* same steps as Apply in the GUI */
        $commands = ['template reload OPNsense/GeoBlock', 'filter reload', 'geoblock reconfigure'];
        $services[] = [
            'description' => gettext('GeoBlock country lists'),
            'configd' => ['restart' => $commands, 'start' => $commands],
            'nocheck' => true,
            'name' => 'geoblock',
        ];
    }
    return $services;
}

function geoblock_xmlrpc_sync()
{
    return [[
        'description' => gettext('GeoBlock'),
        'section' => 'OPNsense.GeoBlock',
        'id' => 'geoblock',
        'services' => ['geoblock'],
    ]];
}
