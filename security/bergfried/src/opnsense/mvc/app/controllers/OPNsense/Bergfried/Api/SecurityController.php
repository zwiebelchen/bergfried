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

/**
 * Security policies: one action per application for a group of clients
 * @package OPNsense\Bergfried\Api
 */
class SecurityController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'bergfried';
    protected static $internalModelClass = 'OPNsense\Bergfried\Bergfried';

    const STATUS_FILE = '/var/db/bergfried/status.json';
    /* what a line can stand for, in this order; ads and threats have tabs of their own */
    const PREFIXES = ['app', 'dpi', 'dpicat', 'category', 'custom'];

    public function searchPolicyAction()
    {
        $result = $this->searchBase(
            'security.policy',
            ['enabled', 'sequence', 'name', 'interfaces', 'network', 'users', 'schedule', 'entries', 'ips', 'ips_mode',
             'safesearch', 'urls'],
            'sequence'
        );
        $status = json_decode(@file_get_contents(self::STATUS_FILE) ?: '{}', true);
        foreach ($result['rows'] as &$row) {
            $row['lines'] = $status['security'][$row['uuid']] ?? [];
            $row['notes'] = $status['security_notes'][$row['uuid']] ?? [];
            $row['ips_status'] = $status['ips'][$row['uuid']] ?? null;
        }
        return $result;
    }

    public function getPolicyAction($uuid = null)
    {
        return $this->getBase('security', 'security.policy', $uuid);
    }

    public function addPolicyAction()
    {
        return $this->addBase('security', 'security.policy');
    }

    public function setPolicyAction($uuid)
    {
        return $this->setBase('security', 'security.policy', $uuid);
    }

    public function delPolicyAction($uuid)
    {
        return $this->delBase('security.policy', $uuid);
    }

    public function togglePolicyAction($uuid, $enabled = null)
    {
        return $this->toggleBase('security.policy', $uuid, $enabled);
    }

    /**
     * applications, protocols and gateways for the editor
     */
    public function optionsAction()
    {
        /* a new policy that is never stored: its selector and gateway fields know all options */
        $node = $this->getModel()->policies->policy->Add();
        $selectors = array_fill_keys(self::PREFIXES, []);
        foreach ($node->selectors->getNodeData() as $key => $option) {
            $prefix = explode(':', $key)[0];
            if (isset($selectors[$prefix])) {
                $selectors[$prefix][] = ['key' => $key, 'name' => $option['value']];
            }
        }
        $gateways = [];
        foreach ($node->gateway->getNodeData() as $key => $option) {
            if ($key !== '') {
                $gateways[] = ['key' => $key, 'name' => $option['value']];
            }
        }
        return ['selectors' => $selectors, 'gateways' => $gateways];
    }
}
