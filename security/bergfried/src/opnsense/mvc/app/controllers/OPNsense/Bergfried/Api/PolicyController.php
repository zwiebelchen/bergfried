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
 * Policies and custom objects (grids)
 * @package OPNsense\Bergfried\Api
 */
class PolicyController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'bergfried';
    protected static $internalModelClass = 'OPNsense\Bergfried\Bergfried';

    const STATUS_FILE = '/var/db/bergfried/status.json';

    /**
     * last compiler result per policy (entries, warnings), keyed by uuid
     * @return array
     */
    private function compileStatus()
    {
        $data = json_decode(@file_get_contents(self::STATUS_FILE) ?: '{}', true);
        return is_array($data['policies'] ?? null) ? $data['policies'] : [];
    }

    /* policies */

    public function searchPolicyAction()
    {
        $result = $this->searchBase(
            'policies.policy',
            ['enabled', 'sequence', 'action', 'traffic', 'interfaces', 'network', 'selectors', 'log', 'description',
                'schedule', 'users', 'gateway', 'shaper_up', 'shaper_down'],
            'sequence'
        );
        $status = $this->compileStatus();
        foreach ($result['rows'] as &$row) {
            $row['entries'] = $status[$row['uuid']]['entries'] ?? '';
            $row['layers'] = implode(',', $status[$row['uuid']]['layers'] ?? []);
            $row['warnings'] = implode(' / ', $status[$row['uuid']]['warnings'] ?? []);
            /* outside its schedule a policy matches nothing until the schedule starts again */
            $row['inactive'] = $status[$row['uuid']]['inactive'] ?? '';
            $row['online'] = $status[$row['uuid']]['users'] ?? null;
        }
        return $result;
    }

    public function getPolicyAction($uuid = null)
    {
        return $this->getBase('policy', 'policies.policy', $uuid);
    }

    public function addPolicyAction()
    {
        return $this->addBase('policy', 'policies.policy');
    }

    public function setPolicyAction($uuid)
    {
        return $this->setBase('policy', 'policies.policy', $uuid);
    }

    public function delPolicyAction($uuid)
    {
        return $this->delBase('policies.policy', $uuid);
    }

    public function togglePolicyAction($uuid, $enabled = null)
    {
        return $this->toggleBase('policies.policy', $uuid, $enabled);
    }

    /* custom objects */

    public function searchObjectAction()
    {
        return $this->searchBase(
            'objects.object',
            ['enabled', 'name', 'category', 'networks', 'domains', 'description'],
            'name'
        );
    }

    public function getObjectAction($uuid = null)
    {
        return $this->getBase('object', 'objects.object', $uuid);
    }

    public function addObjectAction()
    {
        return $this->addBase('object', 'objects.object');
    }

    public function setObjectAction($uuid)
    {
        return $this->setBase('object', 'objects.object', $uuid);
    }

    public function delObjectAction($uuid)
    {
        /* refuse to remove objects still referenced by a policy */
        $ref = 'custom:' . $uuid;
        foreach ($this->getModel()->policies->policy->iterateItems() as $policy) {
            if (in_array($ref, explode(',', (string)$policy->selectors))) {
                return [
                    'result' => 'failed',
                    'message' => sprintf(
                        gettext('Object is still used by policy "%s".'),
                        (string)$policy->description ?: (string)$policy->sequence
                    )
                ];
            }
        }
        return $this->delBase('objects.object', $uuid);
    }

    public function toggleObjectAction($uuid, $enabled = null)
    {
        return $this->toggleBase('objects.object', $uuid, $enabled);
    }
}
