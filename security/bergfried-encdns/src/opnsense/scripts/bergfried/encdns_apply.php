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
 * Apply the encrypted DNS settings (also on a HA backup after sync). Unbound
 * itself answers DoT and DoH: export the certificate into its chroot, put the
 * rendered server options into /usr/local/etc/unbound.opnsense.d while
 * enabled, restart Unbound when something changed. If Unbound does not come
 * up with the new options, they are taken back at once: DNS must not fail.
 * Prints OK or ERROR <reason>.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Backend;
use OPNsense\Trust\Store;

const STAGED = '/usr/local/etc/bergfried/encdns_unbound.conf';
const INCLUDE_FILE = '/usr/local/etc/unbound.opnsense.d/bergfried_encdns.conf';
const CERT_FILE = '/var/unbound/bergfried_encdns.crt';
const KEY_FILE = '/var/unbound/bergfried_encdns.key';

function unbound_running($wait = 10)
{
    for ($i = 0; $i < $wait; $i++) {
        exec('/bin/pgrep -x unbound', $out, $rc);
        if ($rc == 0) {
            return true;
        }
        sleep(1);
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

function write_if_changed($filename, $content, $mode)
{
    if (@file_get_contents($filename) === $content) {
        return false;
    }
    @mkdir(dirname($filename), 0755, true);
    file_put_contents($filename . '.tmp', $content);
    chmod($filename . '.tmp', $mode);
    rename($filename . '.tmp', $filename);
    return true;
}

$mdl = new \OPNsense\BergfriedEncDns\EncDns();
$backend = new Backend();
$enabled = (string)$mdl->enabled == '1' && ((string)$mdl->dot == '1' || (string)$mdl->doh == '1');
$changed = false;

$backend->configdRun('template reload OPNsense/BergfriedEncDns');

if ($enabled) {
    $cert = Store::getCertificate((string)$mdl->certificate);
    if (empty($cert) || empty($cert['crt']) || empty($cert['prv'])) {
        echo "ERROR The selected certificate or its private key is missing.\n";
        exit(1);
    }
    $chain = certificate_chain($cert);
    /* the Unbound start script hands /var/unbound to the unbound user */
    $changed = write_if_changed(CERT_FILE, $chain, 0640) || $changed;
    $changed = write_if_changed(KEY_FILE, trim($cert['prv']) . "\n", 0600) || $changed;
    $changed = write_if_changed(INCLUDE_FILE, (string)@file_get_contents(STAGED), 0644) || $changed;
    if ($changed) {
        $backend->configdRun('unbound restart');
        if (!unbound_running()) {
            /* take it back, then report */
            write_if_changed(INCLUDE_FILE, "# disabled by Bergfried: Unbound did not start with it\n", 0644);
            $backend->configdRun('unbound restart');
            @unlink(INCLUDE_FILE);
            $backend->configdRun('filter reload');
            echo "ERROR Unbound did not start with encrypted DNS, the change was taken back. " .
                "Check the certificate and that the ports are free (Services: Unbound DNS: Log File).\n";
            exit(1);
        }
    }
} elseif (is_file(INCLUDE_FILE)) {
    /* the start script copies, but never removes: replace the copy with an empty one, then remove ours */
    write_if_changed(INCLUDE_FILE, "# encrypted DNS disabled\n", 0644);
    $backend->configdRun('unbound restart');
    @unlink(INCLUDE_FILE);
    @unlink(CERT_FILE);
    @unlink(KEY_FILE);
}
/* DoQ and DoH3: dnsdist of os-bergfried-dnsdist follows these settings */
$error = '';
if (is_file('/usr/local/opnsense/service/conf/actions.d/actions_bergfried_dnsdist.conf')) {
    $output = trim($backend->configdRun('bergfried_dnsdist apply'));
    if (strpos($output, 'OK') !== 0) {
        $error = preg_replace('/^ERROR /', '', $output);
    }
}
$backend->configdRun('filter reload');
if ($error !== '') {
    echo "ERROR DoT/DoH are active, but DoQ/DoH3 (dnsdist) failed: {$error}\n";
    exit(1);
}
echo "OK\n";
