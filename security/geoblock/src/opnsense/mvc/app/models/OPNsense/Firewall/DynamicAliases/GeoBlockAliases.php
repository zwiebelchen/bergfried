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

namespace OPNsense\Firewall\DynamicAliases;

use OPNsense\GeoBlock\GeoBlock;

/**
 * Register one "external" alias per enabled GeoBlock list (__geoblock_<name>).
 * The table content is maintained by geoblockctl.py, so these aliases can be used
 * in any firewall or NAT rule.
 */
class GeoBlockAliases
{
    public function collect()
    {
        $result = [];
        $mdl = new GeoBlock();
        if ((string)$mdl->general->enabled != '1') {
            return $result;
        }
        foreach ($mdl->lists->list->iterateItems() as $item) {
            if ((string)$item->enabled != '1') {
                continue;
            }
            $name = '__geoblock_' . (string)$item->name;
            $descr = (string)$item->description;
            $result[$name] = [
                'enabled' => '1',
                'counters' => '1',
                'name' => $name,
                'type' => 'external',
                'description' => 'GeoBlock: ' . (!empty($descr) ? $descr : (string)$item->countries),
                'content' => ''
            ];
        }
        return $result;
    }
}
