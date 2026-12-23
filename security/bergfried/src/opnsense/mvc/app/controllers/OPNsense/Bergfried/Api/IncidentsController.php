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
 * Incidents: what belongs together in the event log, one entry per device
 * @package OPNsense\Bergfried\Api
 */
class IncidentsController extends ApiControllerBase
{
    public function listAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried incidents'), true);
        return is_array($data) ? $data : ['rows' => []];
    }

    /**
     * status: solved, false (a false alarm, the same signs of this device do not count for 90 days) or open
     */
    public function closeAction()
    {
        $number = (int)$this->request->getPost('id');
        $status = (string)$this->request->getPost('status');
        if (!$this->request->isPost() || $number < 1 || !in_array($status, ['solved', 'false', 'open'])) {
            return ['status' => 'failed'];
        }
        $note = mb_substr(trim(preg_replace('/[[:cntrl:]]+/u', ' ', (string)$this->request->getPost('note'))), 0, 200);
        $data = json_decode((new Backend())->configdpRun('bergfried incidentsclose', [$number, $status, $note]), true);
        return ['status' => is_array($data) ? $data['status'] : 'failed'];
    }
}
