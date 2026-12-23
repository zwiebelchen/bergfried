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

namespace OPNsense\Bergfried;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\TrafficShaper\TrafficShaper;

/**
 * Bergfried policy model: custom objects and policies, enforced by the
 * compiler in /usr/local/opnsense/scripts/bergfried.
 */
class Bergfried extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        if ((string)$this->devices->approval != 'off' && (string)$this->devices->approval_interfaces == '') {
            $messages->appendMessage(new Message(
                gettext('Choose the networks in which new devices need an approval.'),
                $this->devices->approval_interfaces->__reference
            ));
        }
        $targets = null;
        foreach ($this->policies->policy->iterateItems() as $policy) {
            if (!$validateFullModel && !$policy->isFieldChanged()) {
                continue;
            }
            foreach (['gateway', 'shaper_up', 'shaper_down'] as $name) {
                if ((string)$policy->$name !== '' && ((string)$policy->action != 'pass' || (string)$policy->traffic != 'outbound')) {
                    $messages->appendMessage(new Message(
                        gettext('Gateway and bandwidth need the action pass and outbound traffic.'),
                        $policy->$name->__reference
                    ));
                }
            }
            $up = (string)$policy->shaper_up;
            $down = (string)$policy->shaper_down;
            if ($up !== '' && $down !== '') {
                $targets = $targets ?? (new TrafficShaper())->fetchAllTargets();
                if (($targets[$up]['type'] ?? '') !== ($targets[$down]['type'] ?? '')) {
                    $messages->appendMessage(new Message(
                        gettext('Select two pipes or two queues, pf can not combine them.'),
                        $policy->shaper_down->__reference
                    ));
                }
            }
        }
        return $messages;
    }
}
