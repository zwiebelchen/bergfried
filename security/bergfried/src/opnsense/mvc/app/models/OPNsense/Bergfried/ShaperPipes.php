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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\TrafficShaper\TrafficShaper;

/**
 * Pipes of the traffic shaper for the bandwidth limits of security policies.
 * They are ordinary pipes (Firewall: Shaper: Pipes), marked by their origin
 * and found by their description, see lib/apppolicy.py.
 */
class ShaperPipes
{
    const ORIGIN = 'Bergfried';

    /**
     * @param Bergfried $model
     * @return array description => [kbit, mask]
     */
    private static function wanted($model)
    {
        $result = [];
        foreach ($model->security->policy->iterateItems() as $policy) {
            if ((string)$policy->enabled != '1') {
                continue;
            }
            foreach (explode(',', (string)$policy->entries) as $entry) {
                if (preg_match('/^([a-z0-9_]+:[A-Za-z0-9_.\-]+)=limit:([0-9]{1,9}):(all|client)$/', $entry, $match)) {
                    foreach (['upload' => 'src-ip', 'download' => 'dst-ip'] as $direction => $mask) {
                        $result[sprintf('Bergfried: %s, %s, %s', (string)$policy->name, $match[1], $direction)] = [
                            $match[2], $match[3] == 'client' ? $mask : 'none'
                        ];
                    }
                }
            }
        }
        return $result;
    }

    /**
     * create, change and remove pipes, reload the shaper when something changed
     * @param Bergfried $model
     * @return string|null error message
     */
    public static function sync($model)
    {
        Config::getInstance()->lock();
        $shaper = new TrafficShaper();
        $wanted = self::wanted($model);
        $changed = false;
        $remove = [];
        foreach ($shaper->pipes->pipe->iterateItems() as $uuid => $pipe) {
            if ((string)$pipe->origin != self::ORIGIN) {
                continue;
            }
            $description = (string)$pipe->description;
            if (!isset($wanted[$description])) {
                $remove[] = $uuid;
                continue;
            }
            list($kbit, $mask) = $wanted[$description];
            unset($wanted[$description]);
            if (
                (string)$pipe->bandwidth != $kbit || (string)$pipe->bandwidthMetric != 'Kbit' ||
                (string)$pipe->mask != $mask || (string)$pipe->enabled != '1'
            ) {
                $pipe->setNodes(['enabled' => '1', 'bandwidth' => $kbit, 'bandwidthMetric' => 'Kbit', 'mask' => $mask]);
                $changed = true;
            }
        }
        foreach ($remove as $uuid) {
            $shaper->pipes->pipe->del($uuid);
            $changed = true;
        }
        foreach ($wanted as $description => $settings) {
            $number = $shaper->newPipeNumber();
            $pipe = $shaper->pipes->pipe->Add();
            $pipe->setNodes([
                'number' => $number,
                'enabled' => '1',
                'bandwidth' => $settings[0],
                'bandwidthMetric' => 'Kbit',
                'mask' => $settings[1],
                'description' => $description,
                'origin' => self::ORIGIN,
            ]);
            $changed = true;
        }
        if (!$changed) {
            Config::getInstance()->unlock();
            return null;
        }
        foreach ($shaper->performValidation() as $message) {
            Config::getInstance()->unlock();
            return sprintf(gettext('Traffic shaper: %s'), $message->getMessage());
        }
        $shaper->serializeToConfig();
        Config::getInstance()->save();
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/Shaper');
        $backend->configdRun('template reload OPNsense/IPFW');
        foreach (['shaper reload', 'ipfw reload'] as $action) {
            $output = trim($backend->configdRun($action));
            if ($output != 'OK') {
                return sprintf(gettext('Traffic shaper: %s'), $output);
            }
        }
        return null;
    }
}
