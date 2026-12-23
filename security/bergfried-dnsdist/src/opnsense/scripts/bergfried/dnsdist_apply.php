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

/*
 * Apply what dnsdist has to do (DoQ, DoH3, HTTPS record filter), called by
 * the encrypted DNS settings, the DNS enforcement of the core and the
 * service list. The templates decide (rc.conf.d says whether dnsdist is
 * needed). Unbound gets a local PROXY protocol port while dnsdist runs; if
 * Unbound does not come up with it, the change is taken back at once.
 * Prints OK or ERROR <reason>. "stop" only stops dnsdist.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Backend;
use OPNsense\Trust\Store;

const RC_FILE = '/etc/rc.conf.d/dnsdist';
const CONF_FILE = '/usr/local/etc/dnsdist/dnsdist.conf';
const RC_SCRIPT = '/usr/local/etc/rc.d/dnsdist';
const DNSDIST = '/usr/local/sbin/dnsdist';
const STAGED = '/usr/local/etc/bergfried/dnsdist_unbound.conf';
const INCLUDE_FILE = '/usr/local/etc/unbound.opnsense.d/bergfried_dnsdist.conf';
const CERT_FILE = '/usr/local/etc/dnsdist/bergfried.crt';
const KEY_FILE = '/usr/local/etc/dnsdist/bergfried.key';

function running($name, $wait)
{
    for ($i = 0; $i <= $wait; $i++) {
        exec('/bin/pgrep -x ' . escapeshellarg($name), $out, $rc);
        if ($rc == 0) {
            return true;
        }
        if ($i < $wait) {
            sleep(1);
        }
    }
    return false;
}

/**
 * certificate and intermediates, without a self-signed root: a client has to know it anyway, and dnsdist on FreeBSD
 * gets stuck in the handshake of DoQ and DoH3 when the chain does not fit into the first two packets
 */
function certificate_chain($cert)
{
    $result = trim($cert['crt']) . "\n";
    preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $cert['ca']['crt'] ?? '', $found);
    foreach ($found[0] as $item) {
        $data = openssl_x509_parse($item);
        if ($data === false || ($data['subject'] ?? null) != ($data['issuer'] ?? null)) {
            $result .= $item . "\n";
        }
    }
    return $result;
}

function write_if_changed($filename, $content, $mode, $group = null)
{
    if (@file_get_contents($filename) === $content) {
        if ($group !== null) {
            @chgrp($filename, $group);
        }
        return false;
    }
    @mkdir(dirname($filename), 0755, true);
    file_put_contents($filename . '.tmp', $content);
    chmod($filename . '.tmp', $mode);
    if ($group !== null) {
        /* the PHP of OPNsense has no posix functions to ask first */
        @chgrp($filename . '.tmp', $group);
    }
    rename($filename . '.tmp', $filename);
    return true;
}

function stop_dnsdist()
{
    exec(RC_SCRIPT . ' onestop 2>&1');
}

/* Unbound: local PROXY protocol port for dnsdist, or take it away again */
function unbound_include($backend, $wanted)
{
    if ($wanted) {
        if (!write_if_changed(INCLUDE_FILE, (string)@file_get_contents(STAGED), 0644)) {
            return true;
        }
        $backend->configdRun('unbound restart');
        if (running('unbound', 10)) {
            return true;
        }
        $wanted = false;
        $failed = true;
    }
    if (is_file(INCLUDE_FILE)) {
        /* the start script copies, but never removes: replace the copy with an empty one, then remove ours */
        write_if_changed(INCLUDE_FILE, "# dnsdist not in use\n", 0644);
        $backend->configdRun('unbound restart');
        @unlink(INCLUDE_FILE);
    }
    return empty($failed);
}

$backend = new Backend();
if (($argv[1] ?? '') == 'stop') {
    stop_dnsdist();
    echo "OK\n";
    exit(0);
}

/* see bergfried_loopback6() of os-bergfried: dnsdist does not start without the address */
exec('/sbin/ifconfig lo0 inet6 fd62:6572:6766::1 prefixlen 128 alias 2>/dev/null');
$backend->configdRun('template reload OPNsense/BergfriedDnsdist');
$need = strpos((string)@file_get_contents(RC_FILE), 'YES') !== false;
$conf = (string)@file_get_contents(CONF_FILE);
$quic = strpos($conf, 'addDOQLocal') !== false || strpos($conf, 'addDOH3Local') !== false;

if (!$need) {
    stop_dnsdist();
    unbound_include($backend, false);
    @unlink(CERT_FILE);
    @unlink(KEY_FILE);
    echo "OK\n";
    exit(0);
}
if (!is_executable(DNSDIST)) {
    echo "ERROR dnsdist is not installed, reinstall os-bergfried-dnsdist.\n";
    exit(1);
}
if ($quic) {
    $mdl = new \OPNsense\BergfriedEncDns\EncDns();
    $cert = Store::getCertificate((string)$mdl->certificate);
    if (empty($cert) || empty($cert['crt']) || empty($cert['prv'])) {
        stop_dnsdist();
        echo "ERROR The certificate of encrypted DNS or its private key is missing.\n";
        exit(1);
    }
    $chain = certificate_chain($cert);
    /* dnsdist reads them again as _dnsdist when reloading certificates */
    write_if_changed(CERT_FILE, $chain, 0640, '_dnsdist');
    write_if_changed(KEY_FILE, trim($cert['prv']) . "\n", 0640, '_dnsdist');
}
exec(DNSDIST . ' --check-config -C ' . escapeshellarg(CONF_FILE) . ' 2>&1', $check, $rc);
if ($rc != 0) {
    stop_dnsdist();
    echo 'ERROR dnsdist rejects its configuration: ' . trim(implode(' ', $check)) . "\n";
    exit(1);
}
if (!unbound_include($backend, true)) {
    stop_dnsdist();
    echo "ERROR Unbound did not start with the local port for dnsdist (127.0.0.1:5354), the change was taken back.\n";
    exit(1);
}
exec(RC_SCRIPT . ' restart 2>&1', $out, $rc);
if (!running('dnsdist', 5)) {
    echo 'ERROR dnsdist did not start: ' . trim(implode(' ', $out)) . "\n";
    exit(1);
}
echo "OK\n";
