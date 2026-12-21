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
use OPNsense\Core\Backend;

/**
 * Deep packet inspection settings. The daemon is configured by the Bergfried
 * compiler from the policies, so applying recompiles all policies.
 * @package OPNsense\Bergfried\Api
 */
class DpiController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'dpi';
    protected static $internalModelClass = 'OPNsense\BergfriedDpi\Dpi';

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        /* the Bergfried template carries the settings of all Bergfried plugins */
        $backend->configdRun('template reload OPNsense/Bergfried');
        $output = trim($backend->configdRun('bergfried compile'));
        $backend->configdRun('filter reload');
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'message' => $output];
    }

    public function statusAction()
    {
        $mdl = $this->getModel();
        $output = trim((new Backend())->configdRun('bergfried_dpi status'));
        if ((string)$mdl->enabled != '1') {
            $status = 'disabled';
        } elseif (strpos($output, 'is running') !== false) {
            $status = 'running';
        } elseif (strpos(@file_get_contents('/etc/rc.conf.d/bergfried_dpid') ?: '', 'YES') === false) {
            $status = 'idle';
        } else {
            $status = 'stopped';
        }
        return ['status' => $status, 'output' => $output];
    }

    public function statsAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_dpi stats'), true);
        return is_array($data) ? $data : [];
    }

    public function flushAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        (new Backend())->configdRun('bergfried_dpi flush');
        return ['status' => 'ok'];
    }
}
