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
 * Apply the encrypted DNS settings (also on a HA backup after sync):
 * export the certificate for dnsdist, render the templates, check the
 * configuration and (re)start dnsdist. Prints OK or ERROR <reason>.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Backend;
use OPNsense\Trust\Store;

const CERT_FILE = '/usr/local/etc/dnsdist/bergfried.crt';
const KEY_FILE = '/usr/local/etc/dnsdist/bergfried.key';
const UNBOUND_INCLUDE = '/usr/local/etc/unbound.opnsense.d/bergfried_encdns.conf';

$mdl = new \OPNsense\BergfriedEncDns\EncDns();
$backend = new Backend();
$enabled = (string)$mdl->enabled == '1';
$before = @md5_file(UNBOUND_INCLUDE);

if ($enabled) {
    $cert = Store::getCertificate((string)$mdl->certificate);
    if (empty($cert) || empty($cert['crt']) || empty($cert['prv'])) {
        echo "ERROR The selected certificate or its private key is missing.\n";
        exit(1);
    }
    @mkdir(dirname(CERT_FILE), 0755, true);
    $chain = $cert['crt'] . (!empty($cert['ca']['crt']) ? "\n" . $cert['ca']['crt'] : '');
    file_put_contents(CERT_FILE, $chain . "\n");
    file_put_contents(KEY_FILE, $cert['prv'] . "\n");
    foreach ([CERT_FILE, KEY_FILE] as $filename) {
        chmod($filename, 0640);
        if (function_exists('posix_getgrnam') && posix_getgrnam('_dnsdist') !== false) {
            chgrp($filename, '_dnsdist');
        }
    }
}
$backend->configdRun('template reload OPNsense/BergfriedEncDns');
if ($enabled) {
    $check = trim($backend->configdRun('bergfried_encdns check'));
    if (stripos($check, 'Configuration') === false || stripos($check, 'OK') === false) {
        echo "ERROR {$check}\n";
        exit(1);
    }
}
/* the PROXY protocol port of Unbound is part of its configuration, restart only when it changed */
if ($before !== @md5_file(UNBOUND_INCLUDE)) {
    $backend->configdRun('unbound restart');
}
$backend->configdRun($enabled ? 'bergfried_encdns restart' : 'bergfried_encdns stop');
$backend->configdRun('filter reload');
echo "OK\n";
