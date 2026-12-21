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

namespace OPNsense\Bergfried\FieldTypes;

use OPNsense\Base\FieldTypes\BaseListField;
use OPNsense\Core\Config;

/**
 * Schedule of a policy: the schedules under Firewall: Schedules (by name),
 * empty means always.
 */
class ScheduleField extends BaseListField
{
    protected function actionPostLoadingEvent()
    {
        $options = ['' => gettext('always')];
        $cnf = Config::getInstance()->object();
        if (isset($cnf->schedules)) {
            foreach ($cnf->schedules->children() as $schedule) {
                $name = (string)$schedule->name;
                if ($name !== '') {
                    $descr = (string)$schedule->descr;
                    $options[$name] = $descr !== '' ? "{$name} ({$descr})" : $name;
                }
            }
        }
        $current = (string)$this->internalValue;
        if ($current !== '' && !isset($options[$current])) {
            /* keep a deleted schedule visible, the compiler warns about it */
            $options[$current] = $current . ' (' . gettext('missing') . ')';
        }
        $this->internalOptionList = $options;
        parent::actionPostLoadingEvent();
    }
}
