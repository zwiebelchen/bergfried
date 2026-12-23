#!/usr/local/bin/php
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



/*
 * Puts an earlier version of the settings back and applies it: history_restore.php v12 <user>
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Bergfried\Version;
use OPNsense\Mvc\Request;

$name = $argv[1] ?? '';
$data = preg_match('/^v[0-9]{1,6}$/', $name) ? json_decode((string)@file_get_contents("/var/db/bergfried/history/{$name}.json"), true) : null;
if (!is_array($data)) {
    echo json_encode(['status' => 'failed', 'problems' => ['no such version']]);
    exit(0);
}
$problems = Version::restore($data, $argv[2] ?? 'bergfried');
if (!empty($problems)) {
    echo json_encode(['status' => 'failed', 'problems' => $problems]);
    exit(0);
}
$request = new class extends Request {
    public function isPost(): bool
    {
        return true;
    }
};
$failed = [];
foreach (['Service', 'Identity', 'Tls', 'Htmlfilter', 'Yara', 'Misp', 'Dpi', 'Encdns', 'Waf'] as $part) {
    $class = "OPNsense\\Bergfried\\Api\\{$part}Controller";
    if (class_exists($class)) {
        try {
            $controller = new $class();
            $controller->request = $request;
            $answer = $controller->reconfigureAction();
            if (is_array($answer) && in_array($answer['status'] ?? '', ['failed', 'error'])) {
                $failed[] = $part . ': ' . ($answer['message'] ?? $answer['status']);
            }
        } catch (\Throwable $exc) {
            $failed[] = $part . ': ' . $exc->getMessage();
        }
    }
}
echo json_encode(['status' => 'ok', 'problems' => $failed]);
