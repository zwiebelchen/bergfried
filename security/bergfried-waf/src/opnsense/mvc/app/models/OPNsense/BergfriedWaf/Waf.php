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

namespace OPNsense\BergfriedWaf;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Web application firewall
 * @package OPNsense\BergfriedWaf
 */
class Waf extends BaseModel
{
    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        if ((string)$this->enabled == '1' && (string)$this->interfaces == '') {
            $messages->appendMessage(new Message(gettext('Choose the interface with the public address.'), 'interfaces'));
        }
        if ((string)$this->provider == 'custom') {
            foreach (['oidc_issuer', 'oidc_client', 'oidc_secret'] as $name) {
                if ($this->$name->isEmpty()) {
                    $messages->appendMessage(new Message(gettext('Needed for this provider.'), $name));
                }
            }
            if ((string)$this->oidc_issuer != '' && strpos((string)$this->oidc_issuer, 'https://') !== 0) {
                $messages->appendMessage(new Message(gettext('The provider needs HTTPS.'), 'oidc_issuer'));
            }
        }
        if ((string)$this->logon_host != '' && (string)$this->logon_certificate == '') {
            $messages->appendMessage(new Message(gettext('The logon page needs a certificate.'), 'logon_certificate'));
        }
        foreach ($this->sites->site->iterateItems() as $site) {
            if (($validateFullModel || $site->device->isFieldChanged() || $site->device_ca->isFieldChanged()) &&
                (string)$site->device == '1' && (string)$site->device_ca == '') {
                $messages->appendMessage(new Message(gettext('Choose the authority that issued the certificates of your devices.'), $site->__reference . '.device_ca'));
            }
        }
        return $messages;
    }
}
