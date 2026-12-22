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
 * Encrypted DNS (DoT, DoH) answered by Unbound
 * @package OPNsense\Bergfried\Api
 */
class EncdnsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'encdns';
    protected static $internalModelClass = 'OPNsense\BergfriedEncDns\EncDns';

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        /* same script as the HA sync uses on the backup node */
        $output = trim((new Backend())->configdRun('bergfried_encdns apply'));
        if (strpos($output, 'OK') === 0) {
            return ['status' => 'ok'];
        }
        return ['status' => 'failed', 'message' => preg_replace('/^ERROR /', '', $output)];
    }

    public function statusAction()
    {
        $mdl = $this->getModel();
        /* DoQ and DoH3 come with os-bergfried-dnsdist */
        $quic = is_file('/usr/local/etc/inc/plugins.inc.d/bergfried_dnsdist.inc');
        $quic_status = 'missing';
        if ($quic) {
            $wanted = (string)$mdl->enabled == '1' &&
                ((string)$mdl->doq == '1' || ((string)$mdl->doh == '1' && (string)$mdl->doh3 == '1'));
            exec('/bin/pgrep -x dnsdist', $dout, $drc);
            $quic_status = !$wanted ? 'disabled' : ($drc == 0 ? 'running' : 'stopped');
        }
        exec('/bin/pgrep -x unbound', $out, $rc);
        $active = is_file('/usr/local/etc/unbound.opnsense.d/bergfried_encdns.conf');
        if ((string)$mdl->enabled != '1') {
            $status = 'disabled';
        } elseif ($rc != 0) {
            $status = 'stopped';
        } else {
            $status = $active ? 'running' : 'pending';
        }
        return ['status' => $status, 'quic' => $quic_status];
    }
}
