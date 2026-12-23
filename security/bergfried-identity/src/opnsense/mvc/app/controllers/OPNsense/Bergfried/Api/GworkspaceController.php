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
 * Shared files and programs in Google Workspace
 * @package OPNsense\Bergfried\Api
 */
class GworkspaceController extends ApiControllerBase
{
    public function statusAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_identity googlestatus'), true);
        return is_array($data) ? $data : ['enabled' => false, 'files' => [], 'apps' => [], 'notes' => []];
    }

    public function runAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        (new Backend())->configdRun('bergfried_identity googlerun', true);
        return ['status' => 'ok'];
    }

    public function acceptAction()
    {
        $id = (string)$this->request->getPost('id');
        if (!$this->request->isPost() || !preg_match('/^[A-Za-z0-9!_\-\/.]{3,300}$/', $id)) {
            return ['status' => 'failed'];
        }
        $data = json_decode((new Backend())->configdpRun('bergfried_identity googleaccept', [$id]), true);
        return is_array($data) ? $data : ['status' => 'failed'];
    }
}
