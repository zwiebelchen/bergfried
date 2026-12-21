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

/**
 * register the compiled Bergfried policies with pf on every filter reload,
 * see scripts/bergfried/lib/backends/pf.py for the producer side
 * @param \OPNsense\Firewall\Plugin $fw
 */
function bergfried_firewall($fw)
{
    $filename = '/var/db/bergfried/pf_rules.json';
    if (!is_file($filename)) {
        return;
    }
    $compiled = json_decode(file_get_contents($filename), true);
    if (!is_array($compiled) || empty($compiled['rules'])) {
        return;
    }
    $priority = (int)($compiled['priority'] ?? 150000);
    foreach ($compiled['rules'] as $item) {
        if (
            empty($item['table']) || !preg_match('/^bergfried_[a-f0-9]{1,16}$/', $item['table']) ||
            empty($item['rule']) || !is_array($item['rule'])
        ) {
            continue;
        }
        $fw->registerTable($item['table'], true, $item['file'] ?? null);
        $fw->registerFilterRule($priority, $item['rule'], null, 'bergfried');
    }
}

/**
 * refresh provider data and tables hourly, compilation itself happens on apply
 */
function bergfried_cron()
{
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d bergfried update', '17'];
    return $jobs;
}
