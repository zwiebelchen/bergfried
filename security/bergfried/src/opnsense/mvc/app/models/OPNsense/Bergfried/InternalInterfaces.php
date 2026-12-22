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


namespace OPNsense\Bergfried;

use OPNsense\Core\Config;

/**
 * Interfaces for the policies Bergfried creates itself (applications, ad blocking)
 */
class InternalInterfaces
{
    /**
     * Internal interfaces: assigned and enabled, without a gateway (WAN), never
     * the loopback; VPN interface groups (OpenVPN, WireGuard …) are included,
     * their clients are internal too.
     * @return string comma separated interface keys
     */
    public static function get()
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $intf) {
            $device = (string)$intf->if;
            if (
                empty($intf->enable) || $key == 'wan' || $key == 'lo0' || strpos($device, 'lo') === 0 ||
                !empty((string)$intf->gateway) || !empty((string)$intf->gatewayv6) ||
                in_array((string)$intf->ipaddr, ['dhcp', 'pppoe', 'pptp', 'l2tp'])
            ) {
                continue;
            }
            $result[] = $key;
        }
        return implode(',', $result ?: ['lan']);
    }

    /**
     * Repair policies created before 0.15, which could get only the loopback
     * @param \OPNsense\Base\FieldTypes\BaseField $node policy
     */
    public static function repair($node)
    {
        $interfaces = array_filter(explode(',', (string)$node->interfaces));
        if (empty(array_diff($interfaces, ['lo0']))) {
            $node->interfaces = self::get();
        }
    }
}
