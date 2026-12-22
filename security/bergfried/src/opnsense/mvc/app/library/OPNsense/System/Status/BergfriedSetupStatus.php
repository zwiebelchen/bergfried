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
 * After the installation: leads to the setup assistant until Bergfried is
 * switched on or the hint is dismissed.
 * @package OPNsense\System\Status
 */
class BergfriedSetupStatus extends AbstractStatus
{
    const DISMISSED = '/var/db/bergfried/assistant.dismissed';

    public function __construct()
    {
        $this->internalPriority = 50;
        $this->internalTitle = gettext('Bergfried');
        $this->internalLocation = '/ui/bergfried/assistant';
    }

    public function collectStatus()
    {
        $config = Config::getInstance()->object();
        if (is_file(self::DISMISSED) || (string)($config->OPNsense->Bergfried->general->enabled ?? '') === '1') {
            return;
        }
        $this->internalMessage = gettext('Bergfried is installed, but nothing is active yet. Open the setup assistant.');
        $this->internalStatus = SystemStatusCode::NOTICE;
    }

    public function dismissStatus()
    {
        (new Backend())->configdRun('bergfried dismiss_assistant');
    }
}
