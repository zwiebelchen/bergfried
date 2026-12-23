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
 * refresh the filter lists once a day
 */
function bergfried_htmlfilter_cron()
{
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_htmlfilter update', '37', '4'];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_htmlfilter sandbox', '*'];
    return $jobs;
}

function bergfried_htmlfilter_services()
{
    $services = [];
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    $html = $cnf->OPNsense->BergfriedHtmlFilter ?? null;
    /* switched off on the other node of a cluster, but still active here: must be applied once more */
    $active = strpos((string)@file_get_contents('/etc/rc.conf.d/bergfried_icapd'), 'YES') !== false;
    $dlp = $cnf->OPNsense->BergfriedDlp ?? null;
    if (
        $active || ($html !== null && ((string)$html->enabled == '1' || (string)$html->ips == '1')) ||
        ($dlp !== null && (string)$dlp->enabled == '1') ||
        (string)($cnf->OPNsense->BergfriedCloud->enabled ?? '') == '1' ||
        (string)($cnf->OPNsense->BergfriedSandbox->enabled ?? '') == '1'
    ) {
        $services[] = [
            'description' => gettext('Bergfried HTML filter'),
            'configd' => [
                'restart' => ['bergfried_htmlfilter restart'],
                'start' => ['bergfried_htmlfilter start'],
                'stop' => ['bergfried_htmlfilter stop'],
            ],
            'name' => 'bergfried_icapd',
            'pidfile' => '/var/run/bergfried_icapd.pid',
        ];
    }
    return $services;
}

function bergfried_htmlfilter_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried HTML filter'),
        'section' => 'OPNsense.BergfriedHtmlFilter',
        'id' => 'bergfried_htmlfilter',
        'services' => ['bergfried_icapd'],
    ];
    $result[] = [
        'description' => gettext('Bergfried data loss prevention'),
        'section' => 'OPNsense.BergfriedDlp',
        'id' => 'bergfried_dlp',
        'services' => ['bergfried_icapd'],
    ];
    $result[] = [
        'description' => gettext('Bergfried cloud services'),
        'section' => 'OPNsense.BergfriedCloud',
        'id' => 'bergfried_cloud',
        'services' => ['bergfried_icapd'],
    ];
    $result[] = [
        'description' => gettext('Bergfried sandbox'),
        'section' => 'OPNsense.BergfriedSandbox',
        'id' => 'bergfried_sandbox',
        'services' => ['bergfried_icapd'],
    ];
    return $result;
}
