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

namespace OPNsense\BergfriedTls;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Trust\Store;

/**
 * One click instead of a tour through the menus: sets up what TLS inspection
 * needs in the plugins of OPNsense. Settings that are already there stay.
 *
 *   proxy()    web proxy: transparent, SSL inspection, an own CA
 *   malware()  signatures, ClamAV, c-icap, ICAP in the web proxy
 *
 * @package OPNsense\BergfriedTls
 */
class TlsSetup
{
    const CA_NAME = 'Bergfried TLS inspection';
    const CA_DAYS = 3650;
    const STATE_FILE = '/var/db/bergfried/tls_setup.json';
    const ICAP_URL = 'icap://[::1]:1344/avscan';
    /* a cold start with all signatures takes a while */
    const WAIT_SIGNATURES = 1200;
    const WAIT_CLAMD = 300;

    /**
     * @param array $changes model class => [path => value]
     * @throws \Exception with a readable text
     */
    private static function store($changes)
    {
        $models = [];
        foreach ($changes as $class => $values) {
            if (!class_exists($class)) {
                throw new \Exception(sprintf(gettext('%s is missing, install the plugin first'), $class));
            }
            $model = new $class();
            foreach ($values as $path => $value) {
                $node = $model->getNodeByReference($path);
                if ($node === null) {
                    throw new \Exception(sprintf(gettext('unknown setting %s in %s'), $path, $class));
                }
                $node->setValue($value);
            }
            foreach ($model->performValidation() as $message) {
                throw new \Exception(sprintf('%s: %s (%s)', $class, $message->getMessage(), $message->getField()));
            }
            $models[] = $model;
        }
        /* all or nothing */
        foreach ($models as $model) {
            $model->serializeToConfig();
        }
        Config::getInstance()->save(['description' => 'Bergfried: set up TLS inspection']);
    }

    /**
     * can the CA sign? the public part alone is no use to the web proxy
     */
    private static function usable($refid)
    {
        foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
            if ($refid !== '' && (string)$ca->refid === $refid && (string)$ca->crt !== '' && (string)$ca->prv !== '') {
                $x509 = openssl_x509_parse(base64_decode((string)$ca->crt));
                return is_array($x509) && $x509['validTo_time_t'] > time();
            }
        }
        return false;
    }

    /**
     * CA of the web proxy: the selected one, an earlier one of ours or a new one
     * @return string reference
     */
    private static function certificateAuthority()
    {
        $config = Config::getInstance()->object();
        $selected = (string)($config->OPNsense->proxy->forward->sslcertificate ?? '');
        if (self::usable($selected)) {
            return $selected;
        }
        foreach ($config->ca ?? [] as $ca) {
            if ((string)$ca->descr === self::CA_NAME && self::usable((string)$ca->refid)) {
                return (string)$ca->refid;
            }
        }
        $host = trim((string)($config->system->hostname ?? '') . '.' . (string)($config->system->domain ?? ''), '.');
        $created = Store::createCert('2048', self::CA_DAYS, [
            'organizationName' => 'Bergfried',
            'commonName' => substr(self::CA_NAME . ($host !== '' ? " ({$host})" : ''), 0, 64),
        ], 'sha256', '', 'v3_ca');
        if (empty($created['crt']) || empty($created['prv'])) {
            throw new \Exception(sprintf(gettext('unable to create a CA: %s'), $created['error'] ?? '?'));
        }
        /* directly into the configuration: the lists of CAs in the models are read only once per request */
        $refid = uniqid();
        $ca = $config->addChild('ca');
        $bytes = bin2hex(random_bytes(16));
        $ca->addAttribute('uuid', vsprintf('%s%s-%s-4%s-a%s-%s%s%s', [
            substr($bytes, 0, 4), substr($bytes, 4, 4), substr($bytes, 8, 4), substr($bytes, 12, 3),
            substr($bytes, 15, 3), substr($bytes, 18, 4), substr($bytes, 22, 4), substr($bytes, 26, 4)
        ]));
        $ca->addChild('refid', $refid);
        $ca->addChild('descr', self::CA_NAME);
        $ca->addChild('crt', base64_encode($created['crt']));
        $ca->addChild('prv', base64_encode($created['prv']));
        $ca->addChild('serial', '0');
        Config::getInstance()->save(['description' => 'Bergfried: CA for TLS inspection']);
        return $refid;
    }

    private static function running($backend, $service)
    {
        return strpos((string)$backend->configdRun("{$service} status"), 'is running') !== false;
    }

    /**
     * new settings of the web proxy; a new CA or listener needs a restart
     */
    private static function restartProxy($backend)
    {
        $backend->configdRun('template reload OPNsense/Proxy');
        $backend->configdRun('proxy stop');
        $output = trim((string)$backend->configdRun('proxy start', false, 180));
        for ($i = 0; $i < 10; $i++) {
            if (self::running($backend, 'proxy')) {
                return null;
            }
            sleep(1);
        }
        return $output !== '' ? $output : 'Squid is not running';
    }

    private static function applyInspection($backend)
    {
        $backend->configdRun('template reload OPNsense/BergfriedTls');
        return trim((string)$backend->configdRun('bergfried_tls apply', false, 300));
    }

    /**
     * @return array problems, empty when everything runs
     */
    public static function proxy()
    {
        $backend = new Backend();
        Config::getInstance()->lock();
        try {
            $ca = self::certificateAuthority();
            $config = Config::getInstance()->object()->OPNsense;
            $changes = [
                '\OPNsense\Proxy\Proxy' => [
                    'general.enabled' => '1',
                    'forward.transparentMode' => '1',
                    'forward.sslbump' => '1',
                    'forward.sslurlonly' => '0',
                    'forward.sslcertificate' => $ca,
                ],
                '\OPNsense\BergfriedTls\Tls' => ['enabled' => '1', 'legal_ack' => '1'],
            ];
            if ((string)($config->BergfriedTls->interfaces ?? '') === '') {
                $changes['\OPNsense\BergfriedTls\Tls']['interfaces'] = 'lan';
            }
            self::store($changes);
        } catch (\Throwable $e) {
            return [$e->getMessage()];
        } finally {
            Config::getInstance()->unlock();
        }
        $backend->configdRun('system trust configure', true);
        /* our lists first, Squid does not start without them */
        $output = self::applyInspection($backend);
        $error = self::restartProxy($backend);
        if ($error !== null) {
            /* without Squid the redirected clients would have no web access */
            self::store(['\OPNsense\BergfriedTls\Tls' => ['enabled' => '0']]);
            self::applyInspection($backend);
            $backend->configdRun('filter reload');
            return [sprintf(gettext('Squid does not start, TLS inspection was switched off again: %s'), $error)];
        }
        $backend->configdRun('filter reload');
        if (strpos($output, 'OK') !== 0) {
            return [$output];
        }
        return [];
    }

    private static function progress($text, $running = true, $error = false)
    {
        $data = json_encode(['text' => $text, 'running' => $running, 'error' => $error, 'time' => time(), 'pid' => getmypid()]);
        file_put_contents(self::STATE_FILE . '.tmp', $data);
        rename(self::STATE_FILE . '.tmp', self::STATE_FILE);
    }

    /**
     * in the background (configd: bergfried_tls setup_malware), the page shows the progress.
     * ICAP comes last: until ClamAV answers, downloads pass as before.
     */
    public static function malware()
    {
        $backend = new Backend();
        try {
            self::progress(gettext('starting ClamAV'));
            Config::getInstance()->lock();
            try {
                self::store(['\OPNsense\ClamAV\General' => ['enabled' => '1', 'fc_enabled' => '1']]);
            } finally {
                Config::getInstance()->unlock();
            }
            $backend->configdRun('template reload OPNsense/ClamAV');
            self::progress(gettext('downloading the signatures of ClamAV, this takes some minutes'));
            for ($i = 0; trim((string)$backend->configdRun('clamav freshclam go')) !== 'done'; $i += 5) {
                if ($i >= self::WAIT_SIGNATURES) {
                    throw new \Exception(gettext('the signatures of ClamAV could not be downloaded (Services: ClamAV)'));
                }
                sleep(5);
            }
            self::progress(gettext('ClamAV loads the signatures'));
            $backend->configdRun('clamav start', false, 300);
            for ($i = 0; !self::clamdAnswers(); $i += 3) {
                if ($i >= self::WAIT_CLAMD) {
                    throw new \Exception(gettext('ClamAV does not answer. It needs about 2 GB of memory.'));
                }
                sleep(3);
            }
            self::progress(gettext('connecting ClamAV with the web proxy'));
            Config::getInstance()->lock();
            try {
                self::store([
                    '\OPNsense\CICAP\General' => ['enabled' => '1'],
                    '\OPNsense\CICAP\Antivirus' => ['enable_clamav' => '1'],
                ]);
            } finally {
                Config::getInstance()->unlock();
            }
            $backend->configdRun('template reload OPNsense/CICAP');
            $backend->configdRun('cicap stop');
            $backend->configdRun('cicap start');
            sleep(2);
            if (!self::running($backend, 'cicap')) {
                throw new \Exception(gettext('c-icap does not start (Services: C-ICAP)'));
            }
            Config::getInstance()->lock();
            try {
                $values = ['forward.icap.enable' => '1'];
                if ((string)(Config::getInstance()->object()->OPNsense->proxy->forward->icap->ResponseURL ?? '') === '') {
                    $values['forward.icap.ResponseURL'] = self::ICAP_URL;
                }
                self::store(['\OPNsense\Proxy\Proxy' => $values]);
            } finally {
                Config::getInstance()->unlock();
            }
            foreach (['BergfriedTls', 'BergfriedHtmlFilter'] as $name) {
                if (is_dir("/usr/local/opnsense/service/templates/OPNsense/{$name}")) {
                    $backend->configdRun("template reload OPNsense/{$name}");
                }
            }
            $backend->configdRun('bergfried_tls apply', false, 300);
            $error = self::restartProxy($backend);
            if ($error !== null) {
                self::store(['\OPNsense\Proxy\Proxy' => ['forward.icap.enable' => '0']]);
                self::restartProxy($backend);
                throw new \Exception(sprintf(gettext('Squid does not start with the malware scan, taken back: %s'), $error));
            }
            self::progress(gettext('done'), false);
        } catch (\Throwable $e) {
            self::progress($e->getMessage(), false, true);
        }
    }

    private static function clamdAnswers()
    {
        foreach (['unix:///var/run/clamav/clamd.sock', 'tcp://127.0.0.1:3310'] as $address) {
            $socket = @stream_socket_client($address, $errno, $error, 3);
            if ($socket !== false) {
                stream_set_timeout($socket, 5);
                fwrite($socket, "PING\n");
                $answer = trim((string)fgets($socket));
                fclose($socket);
                if ($answer === 'PONG') {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @return array|null progress of malware()
     */
    public static function state()
    {
        $data = json_decode((string)@file_get_contents(self::STATE_FILE), true);
        if (!is_array($data)) {
            return null;
        }
        if (!empty($data['running']) && time() - $data['time'] > self::WAIT_SIGNATURES + self::WAIT_CLAMD) {
            $data = ['text' => gettext('the last setup did not finish'), 'running' => false, 'error' => true, 'time' => $data['time']];
        }
        return $data;
    }
}
