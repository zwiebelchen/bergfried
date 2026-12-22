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

namespace OPNsense\System\Status;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\System\AbstractStatus;
use OPNsense\System\SystemStatusCode;

/**
 * Protections that are switched on but do not work, see scripts/bergfried/lib/health.py
 * @package OPNsense\System\Status
 */
class BergfriedHealthStatus extends AbstractStatus
{
    public function __construct()
    {
        $this->internalPriority = 10;
        $this->internalTitle = gettext('Bergfried');
        $this->internalLocation = '/ui/bergfried/overview';
    }

    public function collectStatus()
    {
        $config = Config::getInstance()->object();
        if ((string)($config->OPNsense->Bergfried->general->enabled ?? '') !== '1') {
            return;
        }
        $health = json_decode((new Backend())->configdRun('bergfried health'), true);
        if (!is_array($health)) {
            return;
        }
        $failed = array_filter(array_column($health['failed'] ?? [], 'name'), 'is_string');
        if (!empty($failed)) {
            $this->internalMessage = sprintf(gettext('Switched on, but does not work: %s.'), implode(', ', $failed));
            $this->internalStatus = SystemStatusCode::ERROR;
        } elseif (($health['age'] ?? 0) > 900) {
            $this->internalMessage = gettext('The protections were not checked for 15 minutes, does cron run?');
            $this->internalStatus = SystemStatusCode::WARNING;
        }
    }
}
