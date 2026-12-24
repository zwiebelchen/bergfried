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
 * An exception made from an entry of the event log: something harmless was blocked.
 *
 *   dns, sni            the domain goes to the allowed domains
 *   pf, dpi             the address goes to the allowed addresses
 *   fake sign-in page   the site goes to the exceptions of the HTML filter
 *
 * The other layers have a better place for an exception, the page says which.
 */
class EventException
{
    const HTMLFILTER = 'OPNsense\BergfriedHtmlFilter\HtmlFilter';
    const DOMAIN = '/^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/';

    /**
     * @param array $event row of the event log
     * @return array kind (domain, address, site or hint), value, threat: it was on a list of threats
     */
    public static function plan($event)
    {
        $layer = (string)($event['layer'] ?? '');
        $policy = (string)($event['policy'] ?? '');
        $uuid = (string)($event['policy_uuid'] ?? '');
        $result = ['kind' => 'none', 'value' => '', 'layer' => $layer, 'policy' => $policy,
            'threat' => strpos($uuid, 'bergfried-threat-') === 0 || strpos($policy, 'Threat protection') === 0];
        $domain = strtolower(rtrim((string)($event['dst'] ?? ''), '.'));
        $named = preg_match(self::DOMAIN, $domain) && filter_var($domain, FILTER_VALIDATE_IP) === false;
        if ($layer == 'url' && $policy == 'Fake sign-in pages') {
            return $named && class_exists(self::HTMLFILTER) ? array_merge($result, ['kind' => 'site', 'value' => $domain, 'threat' => true]) : $result;
        }
        if (in_array($layer, ['url', 'ips', 'av', 'dlp', 'waf', 'cloud', 'sandbox'])) {
            return array_merge($result, ['kind' => 'hint']);
        }
        if (($event['action'] ?? '') != 'block') {
            return $result;
        }
        if (in_array($layer, ['dns', 'sni'])) {
            return $named ? array_merge($result, ['kind' => 'domain', 'value' => $domain]) : $result;
        }
        if (in_array($layer, ['pf', 'dpi']) && $uuid != '') {
            $address = (string)($event[self::inbound($uuid) ? 'src' : 'dst'] ?? '');
            if (filter_var($address, FILTER_VALIDATE_IP) !== false) {
                return array_merge($result, ['kind' => 'address', 'value' => $address]);
            }
        }
        return $result;
    }

    /** does the policy block connections from outside? */
    private static function inbound($uuid)
    {
        if ($uuid == 'bergfried-threat-in') {
            return true;
        }
        foreach ((new Bergfried())->policies->policy->iterateItems() as $key => $policy) {
            if ($policy->getAttribute('uuid') == $uuid) {
                return (string)$policy->traffic == 'inbound';
            }
        }
        return false;
    }

    /**
     * @param array $event row of the event log
     * @param bool $wide also all names below the domain
     * @param string $user who wants it
     * @return array plan with "result" saved or failed, and "message"
     */
    public static function add($event, $wide, $user)
    {
        $plan = self::plan($event);
        if (!in_array($plan['kind'], ['domain', 'address', 'site'])) {
            return array_merge($plan, ['result' => 'failed']);
        }
        $config = Config::getInstance();
        $config->lock();
        $class = $plan['kind'] == 'site' ? self::HTMLFILTER : __NAMESPACE__ . '\Bergfried';
        $model = new $class();
        $field = ['domain' => 'general.allowlist', 'address' => 'general.allow_addresses', 'site' => 'exempt'][$plan['kind']];
        /* the HTML filter always includes the names below */
        $value = ($plan['kind'] == 'domain' && $wide ? '*.' : '') . $plan['value'];
        $node = $model->getNodeByReference($field);
        $values = array_filter(explode(',', (string)$node));
        if (!in_array($value, $values)) {
            $node->setValue(implode(',', array_merge($values, [$value])));
            foreach ($model->performValidation() as $message) {
                if ($message->getField() == $field) {
                    $config->unlock();
                    return array_merge($plan, ['result' => 'failed', 'message' => $message->getMessage()]);
                }
            }
            $model->serializeToConfig(false, true);
            $config->save(['username' => $user, 'description' => "Bergfried: exception for {$value} from the event log"]);
        } else {
            $config->unlock();
        }
        return array_merge($plan, ['result' => 'saved', 'value' => $value]);
    }
}
