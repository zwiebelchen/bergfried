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
 * look for new rules once a day
 */
function bergfried_yara_cron()
{
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_yara update', '51', '4'];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried_yara hashes', '23'];
    return $jobs;
}

/**
 * as a service, so the HA sync builds the rules on the backup node
 */
function bergfried_yara_services()
{
    $services = [];
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    /* switched off on the other node of a cluster, but still active here: must be applied once more */
    $active = !empty(glob('/var/db/clamav/bergfried-yara*.yar')) || !empty(glob('/var/db/clamav/bergfried-known.*'));
    if ($active || (string)($cnf->OPNsense->BergfriedYara->enabled ?? '') == '1' || (string)($cnf->OPNsense->BergfriedYara->hashes ?? '') == '1') {
        $services[] = [
            'description' => gettext('Bergfried YARA rules'),
            'configd' => ['restart' => ['bergfried_yara apply'], 'start' => ['bergfried_yara apply']],
            'nocheck' => true,
            'name' => 'bergfried_yara',
        ];
    }
    return $services;
}

function bergfried_yara_xmlrpc_sync()
{
    $result = [];
    $result[] = [
        'description' => gettext('Bergfried YARA rules'),
        'section' => 'OPNsense.BergfriedYara',
        'id' => 'bergfried_yara',
        'services' => ['bergfried_yara'],
    ];
    return $result;
}
