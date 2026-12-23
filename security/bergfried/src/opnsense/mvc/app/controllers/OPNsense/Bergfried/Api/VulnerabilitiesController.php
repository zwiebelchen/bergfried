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
use OPNsense\Core\Backend;

/**
 * Holes of the devices from the reports of a scanner
 * @package OPNsense\Bergfried\Api
 */
class VulnerabilitiesController extends ApiControllerBase
{
    const SPOOL = '/var/db/bergfried/vulnerabilities/spool';
    const MAX_SIZE = 128 << 20;

    public function listAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried vulnerabilities'), true);
        return is_array($data) ? $data : ['hosts' => []];
    }

    /**
     * the report itself is the body of the request: XML of Greenbone or CSV.
     * Also for scripts: curl -u key:secret --data-binary @report.xml -H "Content-Type: application/octet-stream" .../import
     */
    public function importAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST expected'];
        }
        $body = $this->request->getRawBody();
        if (!is_string($body) || strlen($body) < 10 || strlen($body) > self::MAX_SIZE) {
            return ['status' => 'failed', 'message' => 'the report is empty or larger than 128 MB'];
        }
        @mkdir(self::SPOOL, 0750, true);
        $filename = sprintf('%s/%.6f-%s', self::SPOOL, microtime(true), bin2hex(random_bytes(4)));
        if (@file_put_contents($filename, $body) !== strlen($body)) {
            @unlink($filename);
            return ['status' => 'failed', 'message' => 'no space left for the report'];
        }
        rename($filename, $filename . '.report');
        $data = json_decode((new Backend())->configdRun('bergfried vulnerabilitiesimport', false, 300), true);
        $reports = is_array($data) ? ($data['reports'] ?? []) : [];
        return end($reports) ?: ['status' => 'failed', 'message' => 'no answer'];
    }

    public function forgetAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $address = (string)$this->request->getPost('address');
        if ($address === '') {
            (new Backend())->configdRun('bergfried vulnerabilitiesforgetall');
        } elseif (filter_var($address, FILTER_VALIDATE_IP) !== false) {
            (new Backend())->configdpRun('bergfried vulnerabilitiesforget', [$address]);
        } else {
            return ['status' => 'failed'];
        }
        return ['status' => 'ok'];
    }
}
