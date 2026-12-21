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
use OPNsense\Trust\Store;

/**
 * Encrypted DNS (DoT, DoH, DoQ) with dnsdist in front of Unbound
 * @package OPNsense\Bergfried\Api
 */
class EncdnsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'encdns';
    protected static $internalModelClass = 'OPNsense\BergfriedEncDns\EncDns';

    const CERT_FILE = '/usr/local/etc/dnsdist/bergfried.crt';
    const KEY_FILE = '/usr/local/etc/dnsdist/bergfried.key';
    const UNBOUND_INCLUDE = '/usr/local/etc/unbound.opnsense.d/bergfried_encdns.conf';

    /**
     * write certificate (with chain) and key for dnsdist
     * @return string|null error
     */
    private function exportCertificate()
    {
        $mdl = $this->getModel();
        $cert = Store::getCertificate((string)$mdl->certificate);
        if (empty($cert) || empty($cert['crt']) || empty($cert['prv'])) {
            return gettext('The selected certificate or its private key is missing.');
        }
        @mkdir(dirname(self::CERT_FILE), 0755, true);
        $chain = $cert['crt'] . (!empty($cert['ca']['crt']) ? "\n" . $cert['ca']['crt'] : '');
        file_put_contents(self::CERT_FILE, $chain . "\n");
        file_put_contents(self::KEY_FILE, $cert['prv'] . "\n");
        foreach ([self::CERT_FILE, self::KEY_FILE] as $filename) {
            chmod($filename, 0640);
            if (function_exists('posix_getgrnam') && posix_getgrnam('_dnsdist') !== false) {
                chgrp($filename, '_dnsdist');
            }
        }
        return null;
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $mdl = $this->getModel();
        $backend = new Backend();
        $enabled = (string)$mdl->enabled == '1';
        $before = @md5_file(self::UNBOUND_INCLUDE);

        if ($enabled && ($error = $this->exportCertificate()) !== null) {
            return ['status' => 'failed', 'message' => $error];
        }
        $backend->configdRun('template reload OPNsense/BergfriedEncDns');
        if ($enabled) {
            $check = trim($backend->configdRun('bergfried_encdns check'));
            if (stripos($check, 'Configuration') === false || stripos($check, 'OK') === false) {
                return ['status' => 'failed', 'message' => $check];
            }
        }
        /* the PROXY protocol port of Unbound is part of its configuration, restart only when it changed */
        if ($before !== @md5_file(self::UNBOUND_INCLUDE)) {
            $backend->configdRun('unbound restart');
        }
        $backend->configdRun($enabled ? 'bergfried_encdns restart' : 'bergfried_encdns stop');
        $backend->configdRun('filter reload');
        return ['status' => 'ok'];
    }

    public function statusAction()
    {
        $mdl = $this->getModel();
        $output = trim((new Backend())->configdRun('bergfried_encdns status'));
        $running = strpos($output, 'is running') !== false;
        return [
            'status' => (string)$mdl->enabled != '1' ? 'disabled' : ($running ? 'running' : 'stopped'),
            'output' => $output,
        ];
    }
}
