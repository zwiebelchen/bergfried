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
 * This firewall as the central one: list of the others, versions, distribution
 * @package OPNsense\Bergfried\Api
 */
class CentralController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'central';
    protected static $internalModelClass = 'OPNsense\Bergfried\Central';

    protected function getModelNodes()
    {
        return array_diff_key($this->getModel()->getNodes(), ['firewalls' => 1]);
    }

    public function searchFirewallAction()
    {
        return $this->searchBase('firewalls.firewall', ['enabled', 'name', 'url', 'groups', 'interfaces'], 'name');
    }

    public function getFirewallAction($uuid = null)
    {
        return $this->getBase('firewall', 'firewalls.firewall', $uuid);
    }

    public function addFirewallAction()
    {
        return $this->addBase('firewall', 'firewalls.firewall');
    }

    public function setFirewallAction($uuid)
    {
        return $this->setBase('firewall', 'firewalls.firewall', $uuid);
    }

    public function delFirewallAction($uuid)
    {
        return $this->delBase('firewalls.firewall', $uuid);
    }

    public function toggleFirewallAction($uuid, $enabled = null)
    {
        return $this->toggleBase('firewalls.firewall', $uuid, $enabled);
    }

    private function run($command, $parameters = [], $timeout = 120)
    {
        $data = json_decode((new Backend())->configdpRun('bergfried ' . $command, $parameters, false, $timeout), true);
        return is_array($data) ? $data : ['error' => gettext('no answer from configd')];
    }

    public function statusAction()
    {
        return $this->run('central_status');
    }

    /**
     * what would happen: every firewall checks the settings without using them
     */
    public function checkAction()
    {
        return $this->request->isPost() ? $this->run('central_check') : ['error' => 'POST'];
    }

    public function pushAction()
    {
        $version = (string)$this->request->getPost('version');
        $comment = mb_substr(trim(preg_replace('/[[:cntrl:]]+/', ' ', (string)$this->request->getPost('comment'))), 0, 200);
        if (!$this->request->isPost() || !preg_match('/^(new|v[0-9]{1,6})$/', $version)) {
            return ['error' => 'POST'];
        }
        $groups = (string)($this->request->getPost('groups') ?: '*');
        if (!preg_match('/^(\*|[\p{L}\p{N}_\-. ,]{1,2000})$/u', $groups)) {
            return ['error' => 'groups'];
        }
        /* takes minutes, the page shows how far it is */
        (new Backend())->configdpRun('bergfried central_push', [$version, $this->getUserName(), $groups, $comment], true);
        return ['status' => 'started'];
    }

    public function diffAction($version)
    {
        return preg_match('/^v[0-9]{1,6}$/', $version) ? $this->run('central_diff', [$version]) : ['error' => 'version'];
    }

    /**
     * SHA-256 of the certificate a firewall shows now, for the administrator to compare
     */
    public function certificateAction()
    {
        $url = (string)$this->request->getPost('url');
        if (!$this->request->isPost() || !preg_match('/^https:\/\/([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?\/?$/', $url)) {
            return ['error' => gettext('Enter the address first.')];
        }
        return $this->run('central_certificate', [$url]);
    }
}
