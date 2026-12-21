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
use OPNsense\Core\Config;

/**
 * Blocked applications as tiles: maintains one regular Bergfried policy
 * (origin "apps") with the selected app: selectors.
 * @package OPNsense\Bergfried\Api
 */
class ApplicationsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'applications';
    protected static $internalModelClass = 'OPNsense\Bergfried\Bergfried';

    const CATALOG = '/usr/local/opnsense/data/bergfried/catalog/app.json';

    private function catalog()
    {
        $data = json_decode(@file_get_contents(self::CATALOG) ?: '{}', true);
        return is_array($data['items'] ?? null) ? $data : [];
    }

    private function findPolicy()
    {
        foreach ($this->getModel()->policies->policy->iterateItems() as $node) {
            if ((string)$node->origin == 'apps') {
                return $node;
            }
        }
        return null;
    }

    public function getAction()
    {
        $catalog = $this->catalog();
        $policy = $this->findPolicy();
        $blocked = [];
        if ($policy !== null && (string)$policy->enabled == '1') {
            foreach (explode(',', (string)$policy->selectors) as $selector) {
                if (strpos($selector, 'app:') === 0) {
                    $blocked[] = substr($selector, 4);
                }
            }
        }
        $apps = [];
        foreach ($catalog['items'] ?? [] as $key => $name) {
            $apps[] = [
                'key' => $key,
                'name' => $name,
                'group' => $catalog['groups'][$key] ?? 'Other',
                'blocked' => in_array($key, $blocked),
            ];
        }
        return [
            'installed' => !empty($catalog),
            'network' => $policy !== null ? (string)$policy->network : 'any',
            'apps' => $apps,
        ];
    }

    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $catalog = $this->catalog();
        if (empty($catalog)) {
            return ['result' => 'failed', 'message' => gettext('Install os-bergfried-appcontrol to block applications.')];
        }
        $selected = [];
        foreach (explode(',', (string)$this->request->getPost('blocked')) as $key) {
            if (isset($catalog['items'][$key])) {
                $selected[] = 'app:' . $key;
            }
        }
        $network = trim((string)$this->request->getPost('network'));

        Config::getInstance()->lock();
        $node = $this->findPolicy();
        if ($node === null) {
            if (empty($selected)) {
                return ['result' => 'saved'];
            }
            $node = $this->getModel()->policies->policy->Add();
            $interface = 'lan';
            foreach (Config::getInstance()->object()->interfaces->children() as $key => $intf) {
                if ($key != 'wan' && !empty($intf->enable)) {
                    $interface = $key;
                    break;
                }
            }
            $node->setNodes([
                'sequence' => '900',
                'action' => 'block',
                'traffic' => 'outbound',
                'interfaces' => $interface,
                'ipprotocol' => 'inet46',
                'log' => '1',
                'description' => 'Blocked applications',
                'origin' => 'apps',
            ]);
        }
        $node->setNodes([
            /* the selection is required, keep the last one when everything is unblocked */
            'enabled' => empty($selected) ? '0' : '1',
            'network' => $network !== '' ? $network : 'any',
            'selectors' => empty($selected) ? (string)$node->selectors : implode(',', $selected),
        ]);
        $result = $this->validate($node, 'applications');
        if (!empty($result['validations'])) {
            $result['result'] = 'failed';
            return $result;
        }
        $this->save(false, true);
        return ['result' => 'saved'];
    }
}
