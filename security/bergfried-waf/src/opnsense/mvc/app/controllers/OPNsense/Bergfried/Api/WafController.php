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
 * Web application firewall in front of own web servers
 * @package OPNsense\Bergfried\Api
 */
class WafController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'waf';
    protected static $internalModelClass = 'OPNsense\BergfriedWaf\Waf';

    protected function getModelNodes()
    {
        /* the sites have a table of their own */
        return ['waf' => array_diff_key($this->getModel()->getNodes(), ['sites' => 1])];
    }

    public function searchSiteAction()
    {
        return $this->searchBase('sites.site', null, 'name');
    }

    public function getSiteAction($uuid = null)
    {
        return $this->getBase('site', 'sites.site', $uuid);
    }

    public function addSiteAction()
    {
        return $this->addBase('site', 'sites.site');
    }

    public function setSiteAction($uuid)
    {
        return $this->setBase('site', 'sites.site', $uuid);
    }

    public function delSiteAction($uuid)
    {
        return $this->delBase('sites.site', $uuid);
    }

    public function toggleSiteAction($uuid, $enabled = null)
    {
        return $this->toggleBase('sites.site', $uuid, $enabled);
    }

    /**
     * a false alarm: switch a rule off for one site, below a path or everywhere
     */
    public function allowAction($uuid)
    {
        $entry = (string)$this->request->getPost('entry');
        if (!$this->request->isPost() || !preg_match('/^\d{6}( \/[A-Za-z0-9._~\/%@:+-]*)?$/', $entry)) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $node = $this->getModel()->getNodeByReference('sites.site.' . $uuid);
        if ($node === null) {
            return ['result' => 'not found'];
        }
        $list = array_filter(explode(',', (string)$node->exceptions));
        if (!in_array($entry, $list)) {
            $list[] = $entry;
            $node->exceptions = implode(',', $list);
        }
        return $this->validateAndSave($node, 'site');
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/BergfriedWaf');
        /* loading the rules takes a few seconds for every different site */
        $output = trim($backend->configdRun('bergfried_waf apply', false, 180));
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'message' => $output];
    }

    /**
     * everybody has to sign in again
     */
    public function signoutAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $output = trim((new Backend())->configdRun('bergfried_waf signout', false, 180));
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'message' => $output];
    }

    public function statusAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_waf status'), true);
        return is_array($data) ? $data : [];
    }
}
