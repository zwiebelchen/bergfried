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

namespace OPNsense\BergfriedIdentity;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Settings of the user identification
 * @package OPNsense\BergfriedIdentity
 */
class Identity extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        if ((string)$this->entra_enabled == '1') {
            foreach (['entra_tenant', 'entra_client', 'entra_secret'] as $name) {
                if ((string)$this->$name == '') {
                    $messages->appendMessage(new Message(gettext('Needed for Microsoft Entra ID.'), $this->$name->__reference));
                }
            }
        }
        if ((string)$this->google_enabled == '1') {
            if ((string)$this->google_admin == '') {
                $messages->appendMessage(new Message(gettext('Needed for Google Workspace.'), $this->google_admin->__reference));
            }
            $key = json_decode((string)$this->google_secret, true);
            if (!is_array($key) || ($key['type'] ?? '') != 'service_account' || empty($key['client_email']) || empty($key['private_key'])) {
                $messages->appendMessage(new Message(
                    gettext('Paste the whole content of the JSON file with the key of the service account.'),
                    $this->google_secret->__reference
                ));
            }
        }
        if (
            (string)$this->enabled == '1' && empty((string)$this->ldap_server) && (string)$this->local_users != '1' &&
            (string)$this->entra_enabled != '1'
        ) {
            $messages->appendMessage(new Message(
                gettext('Select the LDAP server of your Active Directory or use local users.'),
                $this->ldap_server->__reference
            ));
        }
        return $messages;
    }
}
