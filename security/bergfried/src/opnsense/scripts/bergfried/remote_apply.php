#!/usr/local/bin/php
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



/*
 * Applies settings that came from a central firewall, waits for its confirmation and goes back to the previous ones without it.
 *   remote_apply.php          after a transfer
 *   remote_apply.php check    every minute: the firewall was restarted while we waited
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Bergfried\Api\ServiceController;
use OPNsense\Bergfried\Distribution;
use OPNsense\Mvc\Request;

function apply()
{
    $request = new class extends Request {
        public function isPost(): bool
        {
            return true;
        }
    };
    foreach (['OPNsense\Bergfried\Api\ServiceController', 'OPNsense\Bergfried\Api\HtmlfilterController'] as $class) {
        if (class_exists($class)) {
            $controller = new $class();
            $controller->request = $request;
            $controller->reconfigureAction();
        }
    }
}

$lock = fopen('/var/run/bergfried_remote.lock', 'c');
if (!flock($lock, LOCK_EX | LOCK_NB)) {
    /* the running one sees the new settings, too: it reads them again below */
    exit(0);
}
$distribution = new Distribution();
if (($argv[1] ?? '') !== 'check') {
    do {
        $before = $distribution->state();
        apply();
        $distribution->applied($before['time']);
        while ($distribution->state()['pending'] && $distribution->state()['time'] == $before['time']) {
            if ($distribution->rollback()) {
                syslog(LOG_WARNING, 'bergfried: the central firewall has not confirmed its settings, the previous ones are back');
                apply();
                exit(0);
            }
            sleep(2);
        }
        $again = $distribution->state()['time'] != $before['time'];
    } while ($again);
    exit(0);
}
if ($distribution->rollback()) {
    syslog(LOG_WARNING, 'bergfried: the central firewall has not confirmed its settings, the previous ones are back');
    apply();
}
