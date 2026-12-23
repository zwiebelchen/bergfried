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

namespace OPNsense\Bergfried\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\BergfriedHtmlFilter\Cloud;
use OPNsense\BergfriedHtmlFilter\Dlp;
use OPNsense\BergfriedHtmlFilter\HtmlFilter;
use OPNsense\BergfriedHtmlFilter\Sandbox;
use OPNsense\Core\Backend;

/**
 * HTML filter: advertisements and cookie notices in decrypted pages
 * @package OPNsense\Bergfried\Api
 */
class HtmlfilterController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'htmlfilter';
    protected static $internalModelClass = 'OPNsense\BergfriedHtmlFilter\HtmlFilter';

    const SQUID_INCLUDE = '/usr/local/etc/squid/pre-auth/31-bergfried-htmlfilter.conf';

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        /* one service for the filter, the intrusion prevention and the data loss prevention */
        $html = new HtmlFilter();
        $wanted = (string)$html->enabled == '1' || (string)$html->ips == '1' || (string)(new Dlp())->enabled == '1' || (string)(new Cloud())->enabled == '1' || (string)(new Sandbox())->enabled == '1';
        $before = @md5_file(self::SQUID_INCLUDE);
        $backend->configdRun('template reload OPNsense/BergfriedHtmlFilter');
        /* rules for users: the compiler finds their addresses */
        $backend->configdRun('template reload OPNsense/Bergfried');
        /* downloads missing lists, may take a while */
        $output = trim($backend->configdRun('bergfried_htmlfilter apply', false, 600));
        /* the compiler selects the rules for decrypted traffic */
        $backend->configdRun('bergfried compile', false, 300);
        if (is_file('/usr/local/opnsense/service/conf/actions.d/actions_bergfried_identity.conf')) {
            /* a group named for the first time is read now, not with the next regular run */
            $backend->configdRun('bergfried_identity groups', true);
        }
        if ($wanted) {
            /* does nothing when it runs, settings are read again within seconds */
            $backend->configdRun('bergfried_htmlfilter start');
        }
        $backend->configdRun('bergfried_htmlfilter inspect', false, 120);
        if ($before !== @md5_file(self::SQUID_INCLUDE)) {
            $backend->configdRun('proxy reload');
        }
        if (!$wanted) {
            $backend->configdRun('bergfried_htmlfilter stop');
        }
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'message' => $output];
    }

    public function statusAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_htmlfilter status'), true);
        return is_array($data) ? $data : [];
    }
}
