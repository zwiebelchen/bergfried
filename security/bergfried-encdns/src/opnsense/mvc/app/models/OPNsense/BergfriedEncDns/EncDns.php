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

namespace OPNsense\BergfriedEncDns;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class EncDns extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        if ((string)$this->enabled == '1') {
            if ((string)$this->dot == '0' && (string)$this->doh == '0' && (string)$this->doq == '0') {
                $messages->appendMessage(new Message(gettext('Enable at least one protocol.'), $this->dot->__reference));
            }
            /* DoH3 (UDP) shares the DoH port with DoH (TCP), DoQ (UDP) may share 853 with DoT (TCP) */
            if (
                (string)$this->doh == '1' && (string)$this->doh3 == '1' && (string)$this->doq == '1'
                && (string)$this->doh_port == (string)$this->doq_port
            ) {
                $messages->appendMessage(new Message(
                    gettext('DoH over HTTP/3 and DoQ both use UDP, choose different ports.'),
                    $this->doq_port->__reference
                ));
            }
            if ((string)$this->dot == '1' && (string)$this->doh == '1' && (string)$this->dot_port == (string)$this->doh_port) {
                $messages->appendMessage(new Message(gettext('DoT and DoH both use TCP, choose different ports.'), $this->doh_port->__reference));
            }
            if ((string)$this->doh == '1' && in_array((string)$this->doh_port, ['53', '80', '443'])) {
                $messages->appendMessage(new Message(
                    gettext('This port is used by DNS or the web interface, choose another one, e.g. 4443.'),
                    $this->doh_port->__reference
                ));
            }
        }
        return $messages;
    }
}
