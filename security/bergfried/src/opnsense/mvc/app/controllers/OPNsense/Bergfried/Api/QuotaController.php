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
 * Data volume per user and device
 * @package OPNsense\Bergfried\Api
 */
class QuotaController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'quota';
    protected static $internalModelClass = 'OPNsense\Bergfried\Quota';

    protected function getModelNodes()
    {
        /* they have tables of their own */
        return array_diff_key($this->getModel()->getNodes(), ['quotas' => 1, 'times' => 1]);
    }

    public function searchItemAction()
    {
        return $this->searchBase('quotas.quota', null, 'name');
    }

    public function getItemAction($uuid = null)
    {
        return $this->getBase('item', 'quotas.quota', $uuid);
    }

    public function addItemAction()
    {
        return $this->addBase('item', 'quotas.quota');
    }

    public function setItemAction($uuid)
    {
        return $this->setBase('item', 'quotas.quota', $uuid);
    }

    public function delItemAction($uuid)
    {
        return $this->delBase('quotas.quota', $uuid);
    }

    public function toggleItemAction($uuid, $enabled = null)
    {
        return $this->toggleBase('quotas.quota', $uuid, $enabled);
    }

    public function searchTimeAction()
    {
        return $this->searchBase('times.time', null, 'name');
    }

    public function getTimeAction($uuid = null)
    {
        return $this->getBase('time', 'times.time', $uuid);
    }

    public function addTimeAction()
    {
        return $this->addBase('time', 'times.time');
    }

    public function setTimeAction($uuid)
    {
        return $this->setBase('time', 'times.time', $uuid);
    }

    public function delTimeAction($uuid)
    {
        return $this->delBase('times.time', $uuid);
    }

    public function toggleTimeAction($uuid, $enabled = null)
    {
        return $this->toggleBase('times.time', $uuid, $enabled);
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/Bergfried');
        if (is_file('/usr/local/opnsense/service/conf/actions.d/actions_bergfried_identity.conf')) {
            /* a group named for the first time is read now, not with the next regular run */
            $backend->configdRun('bergfried_identity groups', false, 60);
        }
        /* the anchor has to be in the rules of the firewall */
        $backend->configdRun('filter reload');
        $output = trim($backend->configdRun('bergfried quotaapply', false, 120));
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'message' => $output];
    }

    public function statusAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried quota'), true);
        return is_array($data) ? $data : ['enabled' => false, 'rows' => [], 'days' => []];
    }

    /**
     * what this user or device has used up to now does not count any more
     */
    public function forgiveAction()
    {
        $who = (string)$this->request->getPost('who');
        if (!$this->request->isPost() || !preg_match('/^(user|device|address):[^,"\'\\\\\x00-\x1f]{1,200}$/u', $who)) {
            return ['status' => 'failed'];
        }
        $data = json_decode((new Backend())->configdpRun('bergfried quotaforgive', [$who]), true);
        return is_array($data) ? $data : ['status' => 'failed'];
    }
}
