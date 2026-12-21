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
 * Ad blocking made easy: one form that maintains a regular Bergfried policy
 * (origin "adblock") with the selected HaGeZi lists, plus the shared allowlist.
 * The policy stays visible and editable in the policy grid.
 * @package OPNsense\Bergfried\Api
 */
class AdblockController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'adblock';
    protected static $internalModelClass = 'OPNsense\Bergfried\Bergfried';

    const CATALOG = '/usr/local/opnsense/data/bergfried/catalog/ads.json';
    const LEVELS = ['light', 'multi', 'pro', 'pro.plus', 'ultimate'];
    const EXTRAS = ['popupads', 'fake', 'tif'];
    const STATUS_FILE = '/var/db/bergfried/status.json';

    private function catalog()
    {
        $data = json_decode(@file_get_contents(self::CATALOG) ?: '{}', true);
        return is_array($data['items'] ?? null) ? $data['items'] : [];
    }

    private function findPolicy()
    {
        foreach ($this->getModel()->policies->policy->iterateItems() as $uuid => $node) {
            if ((string)$node->origin == 'adblock') {
                return $node;
            }
        }
        return null;
    }

    private static function options($keys, $names, $selected)
    {
        $result = [];
        foreach ($keys as $key) {
            if (isset($names[$key])) {
                $result[$key] = ['value' => $names[$key], 'selected' => in_array($key, $selected) ? 1 : 0];
            }
        }
        return $result;
    }

    public function getAction()
    {
        $catalog = $this->catalog();
        $policy = $this->findPolicy();
        $selectors = $policy ? explode(',', (string)$policy->selectors) : ['ads:multi'];
        $keys = array_map(function ($x) {
            return substr($x, 4);
        }, array_filter($selectors, function ($x) {
            return strpos($x, 'ads:') === 0;
        }));
        $level = array_values(array_intersect(self::LEVELS, $keys))[0] ?? 'multi';
        $allowlist = [];
        foreach (array_filter(explode(',', (string)$this->getModel()->general->allowlist)) as $domain) {
            $allowlist[$domain] = ['value' => $domain, 'selected' => 1];
        }
        $status = json_decode(@file_get_contents(self::STATUS_FILE) ?: '{}', true);
        $uuid = $policy ? $policy->getAttribute('uuid') : null;
        return [
            'adblock' => [
                'installed' => !empty($catalog) ? '1' : '0',
                'enabled' => $policy && (string)$policy->enabled == '1' ? '1' : '0',
                'level' => self::options(self::LEVELS, $catalog, [$level]),
                'extras' => self::options(self::EXTRAS, $catalog, $keys),
                'network' => $policy ? (string)$policy->network : 'any',
                'allowlist' => $allowlist,
                'entries' => $uuid ? ($status['policies'][$uuid]['entries'] ?? 0) : 0,
                'warnings' => $uuid ? implode(' / ', $status['policies'][$uuid]['warnings'] ?? []) : '',
            ]
        ];
    }

    /**
     * allow a domain from the dashboard: add it to the shared allowlist and apply
     */
    public function allowAction()
    {
        $domain = strtolower(trim((string)$this->request->getPost('domain')));
        if (!$this->request->isPost() || !preg_match('/^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,62}\.)+[a-z0-9-]{2,63})$/', $domain)) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $current = array_filter(explode(',', (string)$mdl->general->allowlist));
        if (!in_array($domain, $current)) {
            $current[] = $domain;
            $mdl->general->allowlist = implode(',', $current);
            $result = $this->validate();
            if (!empty($result['validations'])) {
                return ['result' => 'failed', 'validations' => $result['validations']];
            }
            $this->save(false, true);
        }
        $backend = new \OPNsense\Core\Backend();
        $backend->configdRun('template reload OPNsense/Bergfried');
        $output = trim($backend->configdRun('bergfried compile'));
        if (strpos($output, 'dns changed') !== false) {
            $backend->configdRun('unbound dnsbl', true);
        }
        if (strpos($output, 'sni changed') !== false) {
            $backend->configdRun('ids reload', true);
        }
        return ['result' => 'saved', 'domain' => $domain];
    }

    public function setAction()
    {
        $result = ['result' => 'failed'];
        if (!$this->request->isPost() || !$this->request->hasPost('adblock')) {
            return $result;
        }
        $post = $this->request->getPost('adblock');
        $catalog = $this->catalog();
        if (empty($catalog)) {
            return ['result' => 'failed', 'message' => gettext('Install os-bergfried-webfilter to use ad blocking.')];
        }
        $level = in_array($post['level'] ?? '', self::LEVELS) ? $post['level'] : 'multi';
        $selectors = ['ads:' . $level];
        foreach (explode(',', (string)($post['extras'] ?? '')) as $extra) {
            if (in_array($extra, self::EXTRAS)) {
                $selectors[] = 'ads:' . $extra;
            }
        }

        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $mdl->general->allowlist = (string)($post['allowlist'] ?? '');
        $node = $this->findPolicy();
        if ($node === null) {
            $node = $mdl->policies->policy->Add();
            /* DNS policies ignore interfaces, but the field is required: use the first internal one */
            $interface = 'lan';
            foreach (Config::getInstance()->object()->interfaces->children() as $key => $intf) {
                if ($key != 'wan' && !empty($intf->enable)) {
                    $interface = $key;
                    break;
                }
            }
            $node->setNodes([
                'sequence' => '1000',
                'action' => 'block',
                'traffic' => 'outbound',
                'interfaces' => $interface,
                'ipprotocol' => 'inet46',
                'log' => '0',
                'description' => 'Ad blocking',
                'origin' => 'adblock',
            ]);
        }
        $node->setNodes([
            'enabled' => !empty($post['enabled']) ? '1' : '0',
            'network' => !empty($post['network']) ? $post['network'] : 'any',
            'selectors' => implode(',', $selectors),
        ]);
        $result = $this->validate($node, 'adblock');
        if (empty($result['validations'])) {
            $this->save(false, true);
            $result = ['result' => 'saved'];
        } else {
            $result['result'] = 'failed';
        }
        return $result;
    }
}
