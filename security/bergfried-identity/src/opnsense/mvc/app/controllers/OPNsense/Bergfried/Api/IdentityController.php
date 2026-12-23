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
 * User identification: settings, the endpoint for the domain controller
 * agents, the user monitor
 * @package OPNsense\Bergfried\Api
 */
class IdentityController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'identity';
    protected static $internalModelClass = 'OPNsense\BergfriedIdentity\Identity';

    const SPOOL_DIR = '/var/db/bergfried/identity/spool';
    const AGENT_FILE = '/usr/local/opnsense/data/bergfried/identity/bergfried-agent.ps1';
    const MAX_EVENTS = 5000;
    const MAX_SPOOL_FILES = 2000;

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/BergfriedIdentity');
        /* which jobs there are depends on the settings, OPNsense only looks when it starts */
        $backend->configdRun('cron restart', true);
        $output = trim($backend->configdRun('bergfried_identity groups'));
        $status = 'ok';
        foreach (explode("\n", $output) as $line) {
            $data = json_decode($line, true);
            if (is_array($data) && ($data['status'] ?? '') == 'error') {
                $status = 'failed';
                $output = $data['message'] ?? $output;
            }
        }
        return ['status' => $status, 'message' => $output];
    }

    /**
     * logon events from a domain controller agent:
     * {"dc": "dc03", "version": "1.0", "events": [{"id": 4768, "time": 1766390000,
     *  "user": "jdoe", "domain": "INTERN", "ip": "192.168.40.23", "workstation": "PC23"}]}
     * An empty event list is a heartbeat.
     */
    public function ingestAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST expected'];
        }
        $mdl = $this->getModel();
        if ((string)$mdl->enabled != '1') {
            return ['status' => 'disabled'];
        }
        $data = json_decode($this->request->getRawBody(), true);
        if (!is_array($data) || !isset($data['events']) || !is_array($data['events'])) {
            return ['status' => 'failed', 'message' => 'invalid payload'];
        }
        $events = [];
        foreach (array_slice($data['events'], 0, self::MAX_EVENTS) as $event) {
            if (
                !is_array($event) || empty($event['user']) || empty($event['ip']) ||
                filter_var($event['ip'], FILTER_VALIDATE_IP) === false ||
                !preg_match('/^[^\x00-\x1f"\/\[\]:;|=,+*?<>]{1,256}$/u', (string)$event['user'])
            ) {
                continue;
            }
            $events[] = [
                'id' => (int)($event['id'] ?? 0),
                'time' => (float)($event['time'] ?? time()),
                'user' => (string)$event['user'],
                'domain' => substr(preg_replace('/[^\w.\-]/u', '', (string)($event['domain'] ?? '')), 0, 64),
                'ip' => (string)$event['ip'],
                'workstation' => substr(preg_replace('/[^\w.\-]/u', '', (string)($event['workstation'] ?? '')), 0, 64),
            ];
        }
        @mkdir(self::SPOOL_DIR, 0750, true);
        if (count(glob(self::SPOOL_DIR . '/*.json')) >= self::MAX_SPOOL_FILES) {
            return ['status' => 'failed', 'message' => 'spool full'];
        }
        $batch = [
            'dc' => substr(preg_replace('/[^\w.\-]/u', '', (string)($data['dc'] ?? 'unknown')), 0, 64),
            'version' => substr(preg_replace('/[^\w.\-]/u', '', (string)($data['version'] ?? '')), 0, 32),
            'remote' => $_SERVER['REMOTE_ADDR'] ?? '',
            'received' => microtime(true),
            'events' => $events,
        ];
        $filename = sprintf('%s/%.6f-%s.json', self::SPOOL_DIR, microtime(true), bin2hex(random_bytes(4)));
        file_put_contents($filename . '.tmp', json_encode($batch));
        rename($filename . '.tmp', $filename);
        (new Backend())->configdRun('bergfried_identity process', true);
        return ['status' => 'ok', 'accepted' => count($events)];
    }

    public function sessionsAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_identity sessions'), true);
        return is_array($data) ? $data : [];
    }

    public function groupListAction()
    {
        $data = json_decode(trim((new Backend())->configdRun('bergfried_identity grouplist')), true);
        return is_array($data) ? $data : ['status' => 'error'];
    }

    public function logoffAction()
    {
        $address = (string)$this->request->getPost('address');
        if (!$this->request->isPost() || filter_var($address, FILTER_VALIDATE_IP) === false) {
            return ['status' => 'failed'];
        }
        $data = json_decode((new Backend())->configdpRun('bergfried_identity logoff', [$address]), true);
        return ['status' => !empty($data['removed']) ? 'ok' : 'failed'];
    }

    /**
     * the agent script for the domain controllers
     */
    public function agentAction()
    {
        $this->response->setContentType('text/plain');
        $this->response->setRawHeader('Content-Disposition: attachment; filename=bergfried-agent.ps1');
        $this->response->setContent(file_get_contents(self::AGENT_FILE));
    }
}
