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
 * Versions of the settings of all Bergfried plugins
 * @package OPNsense\Bergfried\Api
 */
class HistoryController extends ApiControllerBase
{
    private function run($command, $parameters = [], $timeout = 120)
    {
        $data = json_decode((new Backend())->configdpRun('bergfried ' . $command, $parameters, false, $timeout), true);
        return is_array($data) ? $data : ['error' => gettext('no answer from configd')];
    }

    public function listAction()
    {
        return $this->run('history');
    }

    /**
     * what changed: from a version ("before": the one before) to another one or to the settings "now"
     */
    public function diffAction($from, $to = 'now')
    {
        $good = preg_match('/^(v[0-9]{1,6}|before)$/', (string)$from) && preg_match('/^(v[0-9]{1,6}|now)$/', (string)$to);
        return $good ? $this->run('historydiff', [$from, $to]) : ['error' => 'version'];
    }

    public function restoreAction($version)
    {
        if (!$this->request->isPost() || !preg_match('/^v[0-9]{1,6}$/', (string)$version)) {
            return ['status' => 'failed', 'problems' => ['POST']];
        }
        return $this->run('historyrestore', [$version, $this->getUserName()], 900);
    }
}
