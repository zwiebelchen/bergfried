<?php

/**
 *    Copyright (C) 2026 zwiebelchen
 *
 *    All rights reserved.
 *
 *    Redistribution and use in source and binary forms, with or without
 *    modification, are permitted provided that the following conditions are met:
 *
 *    1. Redistributions of source code must retain the above copyright notice,
 *       this list of conditions and the following disclaimer.
 *
 *    2. Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or other materials provided with the distribution.
 *
 *    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 *    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 *    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 *    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 *    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *    POSSIBILITY OF SUCH DAMAGE.
 *
 */

namespace OPNsense\GeoBlock\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;

class ServiceController extends ApiControllerBase
{
    /**
     * apply settings: render config, register aliases, download data (only when due) and fill tables
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $res = trim($backend->configdRun('template reload OPNsense/GeoBlock'));
        if (strtolower($res) != 'ok') {
            throw new UserException(sprintf(gettext('Unable to generate GeoBlock settings (%s)'), $res));
        }
        /* aliases are generated dynamically from our lists, make sure the firewall picks up changes */
        Alias::flushCacheData();
        $backend->configdRun('filter reload');
        $result = json_decode($backend->configdRun('geoblock reconfigure'), true);
        return ['status' => 'ok', 'result' => $result];
    }

    /**
     * manual download, the backend still refuses to fetch more often than once every 24 hours
     */
    public function updateAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $result = json_decode($backend->configdRun('geoblock update_force'), true);
        $backend->configdRun('geoblock load');
        return ['status' => 'ok', 'result' => $result];
    }

    public function statusAction()
    {
        return json_decode((new Backend())->configdRun('geoblock status'), true) ?? [];
    }

    /**
     * access statistics per country
     * @param int $hours time window
     * @param string $interfaces comma separated physical interface names or "all"
     * @param string $action pass, block or all
     */
    public function statsAction($hours = 24, $interfaces = 'all', $action = 'all')
    {
        $hours = max(1, min(8760, (int)$hours));
        $action = in_array($action, ['pass', 'block']) ? $action : 'all';
        $interfaces = preg_match('/^[a-zA-Z0-9_.,]+$/', $interfaces) ? $interfaces : 'all';
        $data = json_decode(
            (new Backend())->configdpRun('geoblock stats', [$hours, $interfaces, $action]),
            true
        ) ?? [];
        /* translate physical interface names to their descriptions */
        $names = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
            if (!empty((string)$node->if)) {
                $names[(string)$node->if] = !empty((string)$node->descr) ? (string)$node->descr : strtoupper($key);
            }
        }
        $data['interface_names'] = $names;
        return $data;
    }

    public function lookupAction($address = '')
    {
        if (!filter_var($address, FILTER_VALIDATE_IP)) {
            return ['status' => 'failed'];
        }
        return json_decode((new Backend())->configdpRun('geoblock lookup', [$address]), true) ?? [];
    }
}
