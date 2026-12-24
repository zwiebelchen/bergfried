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

namespace OPNsense\Bergfried\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\BergfriedTls\TlsSetup;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * TLS inspection: who is redirected to the Squid web proxy (os-squid) and
 * what is never decrypted. SSL bump itself stays in the Squid plugin.
 * @package OPNsense\Bergfried\Api
 */
class TlsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'tls';
    protected static $internalModelClass = 'OPNsense\BergfriedTls\Tls';

    const SQUID_INCLUDES = ['/usr/local/etc/squid/pre-auth/30-bergfried-tls.conf', '/usr/local/etc/squid/pre-auth/31-bergfried-htmlfilter.conf'];
    const HTML_FILTER = '/usr/local/opnsense/scripts/bergfried/htmlfilter.py';

    private function squidIncludes()
    {
        return implode(',', array_map(fn($x) => (string)@md5_file($x), self::SQUID_INCLUDES));
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $before = $this->squidIncludes();
        $backend->configdRun('template reload OPNsense/BergfriedTls');
        $output = trim($backend->configdRun('bergfried_tls apply'));
        if (is_file(self::HTML_FILTER)) {
            /* what passes when a protection fails is carried out by os-bergfried-htmlfilter */
            $backend->configdRun('template reload OPNsense/BergfriedHtmlFilter');
            $backend->configdRun('bergfried_htmlfilter apply', false, 600);
        }
        if (strpos($output, 'restart needed') !== false) {
            /* rules in front of those of the Squid plugin: another file to start with, a running Squid keeps the old one */
            $backend->configdRun('proxy restart');
        } elseif (strpos($output, 'acl changed') !== false || $before !== $this->squidIncludes()) {
            /* Squid rereads its configuration including our ACL, open connections stay */
            $backend->configdRun('proxy reload');
        }
        $backend->configdRun('filter reload');
        /* who is excepted is known at once, not with the next minute */
        $backend->configdRun('bergfried_tls exceptions', true);
        return ['status' => strpos($output, 'OK') === 0 ? 'ok' : 'failed', 'message' => $output];
    }

    /**
     * servers whose programs do not accept the certificate of the firewall
     */
    public function refusedAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_tls refused'), true);
        return is_array($data) ? $data : ['hosts' => []];
    }

    /**
     * no longer decrypt these servers for single users and devices: "www.google.com=user:lars,...", remove=1 takes them back
     */
    public function exceptAction()
    {
        $pairs = array_filter(explode(',', (string)$this->request->getPost('pairs')), fn($x) => strlen($x) < 400 && strpos($x, '=') !== false);
        if (!$this->request->isPost() || empty($pairs)) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $model = $this->getModel();
        $known = array_filter(explode(',', (string)$model->exceptions));
        $model->exceptions = implode(',', (string)$this->request->getPost('remove') === '1' ? array_diff($known, $pairs) : array_unique(array_merge($known, $pairs)));
        return $this->save();
    }

    /**
     * no longer decrypt these servers, the caller applies the settings afterwards
     */
    public function exemptAction()
    {
        $wanted = array_filter(
            explode(',', strtolower((string)$this->request->getPost('hosts'))),
            fn($x) => preg_match('/^[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?$/', $x) && strpos($x, '.') !== false && !filter_var($x, FILTER_VALIDATE_IP)
        );
        if (!$this->request->isPost() || empty($wanted)) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $model = $this->getModel();
        $domains = array_filter(explode(',', (string)$model->bypass_domains));
        $model->bypass_domains = implode(',', array_unique(array_merge($domains, $wanted)));
        return $this->save();
    }

    public function statusAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_tls status'), true);
        $data = is_array($data) ? $data : [];
        $data['setup'] = TlsSetup::state();
        return $data;
    }

    /**
     * set up the web proxy, and on request the malware scan, with one click
     */
    public function setupAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        if ((string)$this->request->getPost('legal') !== '1') {
            return ['status' => 'failed', 'message' => gettext('Confirm the legal notes first.')];
        }
        set_time_limit(600);
        if ((string)$this->request->getPost('proxy', null, '1') === '1') {
            $problems = TlsSetup::proxy();
            if (!empty($problems)) {
                return ['status' => 'failed', 'message' => implode("\n", $problems)];
            }
        }
        if ((string)$this->request->getPost('malware') === '1') {
            (new Backend())->configdRun('bergfried_tls setup_malware', true);
        }
        return ['status' => 'ok'];
    }

    /**
     * CA certificate (public part) selected for SSL inspection in the web proxy
     * @return string|null PEM
     */
    private function caCertificate()
    {
        $cnf = Config::getInstance()->object();
        if (empty($cnf->OPNsense->proxy->forward->sslcertificate)) {
            return null;
        }
        $refid = (string)$cnf->OPNsense->proxy->forward->sslcertificate;
        foreach ($cnf->ca ?? [] as $ca) {
            if ((string)$ca->refid == $refid && !empty((string)$ca->crt)) {
                return base64_decode((string)$ca->crt);
            }
        }
        return null;
    }

    public function caInfoAction()
    {
        $pem = $this->caCertificate();
        if ($pem === null) {
            return ['available' => false];
        }
        $x509 = openssl_x509_parse($pem);
        return [
            'available' => true,
            'name' => $x509['subject']['CN'] ?? '',
            'valid_to' => !empty($x509['validTo_time_t']) ? date('Y-m-d', $x509['validTo_time_t']) : '',
            'sha256' => implode(':', str_split(strtoupper(openssl_x509_fingerprint($pem, 'sha256') ?: ''), 2)),
        ];
    }

    public function caAction()
    {
        $pem = $this->caCertificate();
        if ($pem === null) {
            return ['status' => 'failed', 'message' => gettext('No CA selected in the web proxy.')];
        }
        $this->response->setContentType('application/x-x509-ca-cert');
        $this->response->setRawHeader('Content-Disposition: attachment; filename=bergfried-inspection-ca.crt');
        $this->response->setRawHeader('Pragma: no-cache');
        $this->response->setRawHeader('Expires: 0');
        $this->response->setContent($pem);
    }
}
