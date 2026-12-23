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
use OPNsense\Core\Config;

/**
 * Approval of new devices, page Overview
 * @package OPNsense\Bergfried\Api
 */
class DevicesController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'bergfried';
    protected static $internalModelClass = 'OPNsense\Bergfried\Bergfried';

    /**
     * @param callable $change gets the approved MAC addresses, returns the new ones
     */
    private function change($change)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $node = $this->getModel()->devices;
        $before = array_filter(explode(',', (string)$node->approved));
        $after = array_values(array_unique($change($before)));
        if ($after != array_values($before)) {
            $node->approved = implode(',', $after);
            $result = $this->validateAndSave();
            if (($result['result'] ?? '') != 'saved') {
                return $result;
            }
            $backend = new Backend();
            $backend->configdRun('template reload OPNsense/Bergfried');
            $backend->configdRun('bergfried devicesnow');
        }
        return ['result' => 'saved', 'approved' => count($after)];
    }

    /**
     * networks, devices, users and groups for the selection lists
     */
    public function choicesAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried choices'), true);
        return is_array($data) ? $data : [];
    }

    private function mac()
    {
        $mac = strtolower((string)$this->request->getPost('mac'));
        return preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $mac) ? $mac : null;
    }

    public function approveAction()
    {
        $mac = $this->mac();
        return $mac === null ? ['result' => 'failed'] : $this->change(fn($list) => array_merge($list, [$mac]));
    }

    public function revokeAction()
    {
        $mac = $this->mac();
        return $mac === null ? ['result' => 'failed'] : $this->change(fn($list) => array_diff($list, [$mac]));
    }

    /**
     * all devices known at the moment
     */
    public function approveAllAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried known'), true);
        $known = array_filter(is_array($data) ? $data : [], fn($x) => is_string($x) && preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $x));
        return $this->change(fn($list) => array_merge($list, $known));
    }
}
