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

use OPNsense\Base\ApiControllerBase;
use OPNsense\Bergfried\Bergfried;
use OPNsense\Bergfried\ShaperPipes;
use OPNsense\Core\Backend;

/**
 * Apply and status. Bergfried runs no daemon of its own: "reconfigure"
 * renders the policy, compiles it into the native engines and reloads them.
 * @package OPNsense\Bergfried\Api
 */
class ServiceController extends ApiControllerBase
{
    const STATUS_FILE = '/var/db/bergfried/status.json';

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        /* pipes for bandwidth limits first, the compiler looks them up */
        $error = ShaperPipes::sync(new Bergfried());
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/Bergfried');
        $output = trim($backend->configdRun('bergfried compile'));
        if (is_file('/usr/local/opnsense/service/conf/actions.d/actions_bergfried_identity.conf')) {
            /* a group named for the first time is read now, not with the next regular run */
            $backend->configdRun('bergfried_identity groups', true);
        }
        if (
            strpos($output, 'enforce changed') !== false &&
            is_file('/usr/local/opnsense/service/conf/actions.d/actions_bergfried_dnsdist.conf')
        ) {
            /* the HTTPS record filter (ECH) of the DNS enforcement is a dnsdist listener of os-bergfried-dnsdist */
            $backend->configdRun('bergfried_dnsdist apply');
        }
        /* pf picks up the compiled rules and tables through bergfried_firewall() */
        $backend->configdRun('filter reload');
        if (strpos($output, 'safesearch changed') !== false) {
            /* views of Unbound, needs a restart */
            $result = trim($backend->configdRun('bergfried safesearch', false, 120));
            if (strpos($result, 'OK') !== 0 && $error === null) {
                $error = preg_replace('/^ERROR /', '', $result);
            }
        }
        if (strpos($output, 'dns changed') !== false) {
            /* Unbound's DNSBL loads bergfried_bl.py, rebuilding may take a while for large lists */
            $backend->configdRun('unbound dnsbl', true);
        }
        if (strpos($output, 'sni changed') !== false) {
            /* installs bergfried.rules like any local ruleset and reloads Suricata (USR2) */
            $backend->configdRun('ids reload', true);
        }
        /* QUIC on every port: starts Suricata again when it does not know the setting yet */
        $backend->configdRun('bergfried suricata', true);
        if ($error !== null) {
            return ['status' => 'failed', 'output' => $error];
        }
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'output' => $output];
    }

    /**
     * dashboard data
     * @param int $hours period, 1 to 168
     */
    public function reportAction($hours = 24)
    {
        $hours = max(1, min(168, (int)$hours));
        $output = (new Backend())->configdpRun('bergfried report', [$hours]);
        $data = json_decode($output, true);
        if (!is_array($data)) {
            /* show what went wrong instead of an empty page */
            return ['error' => trim(substr((string)$output, 0, 500)) ?: 'no output from configd (bergfried report)'];
        }
        return $data;
    }

    /**
     * self test: is everything Bergfried generated active?
     */
    /**
     * which protection applies to which network and device
     */
    public function overviewAction()
    {
        if (is_file('/usr/local/opnsense/scripts/bergfried/tls.py')) {
            /* adds up which programs refused the certificate */
            (new Backend())->configdRun('bergfried_tls refused');
        }
        $data = json_decode((new Backend())->configdRun('bergfried overview'), true);
        return is_array($data) ? $data : [];
    }

    /**
     * send a report now, with the settings saved last
     */
    public function mailtestAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        (new Backend())->configdRun('template reload OPNsense/Bergfried');
        $output = trim((new Backend())->configdpRun('bergfried mail', ['test'], false, 120));
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'message' => preg_replace('/^(OK|ERROR) /', '', $output)];
    }

    public function selftestAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried selftest'), true);
        return ['checks' => is_array($data) ? $data : []];
    }

    public function statusAction()
    {
        $data = json_decode(@file_get_contents(self::STATUS_FILE) ?: '{}', true);
        return is_array($data) ? $data : [];
    }
}
