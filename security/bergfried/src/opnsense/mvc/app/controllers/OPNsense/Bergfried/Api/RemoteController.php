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
use OPNsense\Bergfried\Distribution;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Called by a central firewall, with an API key of a user that only has the privilege for these functions.
 * @package OPNsense\Bergfried\Api
 */
class RemoteController extends ApiControllerBase
{
    private function data()
    {
        $data = json_decode((string)$this->request->getPost('data'), true);
        return $this->request->isPost() && is_array($data) ? $data : null;
    }

    public function statusAction()
    {
        $backend = new Backend();
        $health = json_decode($backend->configdRun('bergfried health'), true);
        $config = Config::getInstance()->object();
        return [
            'hostname' => "{$config->system->hostname}.{$config->system->domain}",
            'checks' => is_array($health) ? $health : [],
            'summary' => json_decode($backend->configdRun('bergfried summary'), true) ?: [],
            'distribution' => (new Distribution())->state()
        ];
    }

    /**
     * the event log, from a number on
     */
    public function eventsAction()
    {
        $after = (string)$this->request->getPost('after');
        if (!$this->request->isPost() || !preg_match('/^[0-9]{1,15}$/', $after)) {
            return ['status' => 'failed'];
        }
        return json_decode((new Backend())->configdpRun('bergfried eventsafter', [$after]), true) ?: ['status' => 'failed'];
    }

    /**
     * lists of domains and addresses that the central firewall has downloaded: offer, put (lib/share.py)
     */
    public function listsAction()
    {
        $command = (string)$this->request->getPost('command');
        $data = (string)$this->request->getPost('data');
        if (!$this->request->isPost() || !in_array($command, ['offer', 'put']) || !is_array(json_decode($data, true))) {
            return ['status' => 'failed'];
        }
        $filename = tempnam('/tmp', 'bergfried_state_');
        file_put_contents($filename, $data);
        return json_decode((new Backend())->configdpRun('bergfried lists', [$command, basename($filename)], false, 120), true) ?: ['status' => 'failed'];
    }

    public function checkAction()
    {
        $data = $this->data();
        return $data === null ? ['status' => 'failed'] : ['status' => 'ok', 'problems' => (new Distribution())->import($data, true)];
    }

    public function importAction()
    {
        $data = $this->data();
        if ($data === null) {
            return ['status' => 'failed'];
        }
        $problems = (new Distribution())->import($data);
        if (!empty($problems)) {
            return ['status' => 'failed', 'problems' => $problems];
        }
        /* applied in the background, it may take longer than the central firewall waits */
        (new Backend())->configdRun('bergfried remoteapply', true);
        return ['status' => 'ok', 'problems' => []];
    }

    public function confirmAction()
    {
        $id = (string)$this->request->getPost('id');
        return ['status' => $this->request->isPost() && (new Distribution())->confirm($id) ? 'ok' : 'failed'];
    }
}
