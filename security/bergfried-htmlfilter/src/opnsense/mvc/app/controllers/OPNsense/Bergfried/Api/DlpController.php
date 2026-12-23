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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Data loss prevention in uploads. The service is the one of the HTML filter, so is applying the settings.
 * @package OPNsense\Bergfried\Api
 */
class DlpController extends HtmlfilterController
{
    protected static $internalModelName = 'dlp';
    protected static $internalModelClass = 'OPNsense\BergfriedHtmlFilter\Dlp';

    protected function getModelNodes()
    {
        /* rules and documents have tables of their own */
        return array_diff_key($this->getModel()->getNodes(), ['rules' => 1, 'documents' => 1]);
    }

    public function searchRuleAction()
    {
        return $this->searchBase('rules.rule', null, 'name');
    }

    public function getRuleAction($uuid = null)
    {
        return $this->getBase('rule', 'rules.rule', $uuid);
    }

    public function addRuleAction()
    {
        return $this->addBase('rule', 'rules.rule');
    }

    public function setRuleAction($uuid)
    {
        return $this->setBase('rule', 'rules.rule', $uuid);
    }

    public function delRuleAction($uuid)
    {
        return $this->delBase('rules.rule', $uuid);
    }

    public function toggleRuleAction($uuid, $enabled = null)
    {
        return $this->toggleBase('rules.rule', $uuid, $enabled);
    }

    public function searchDocumentAction()
    {
        return $this->searchBase('documents.document', ['name', 'words', 'added'], 'name');
    }

    public function delDocumentAction($uuid)
    {
        return $this->delBase('documents.document', $uuid);
    }

    /**
     * Only a fingerprint of the document is kept, its text can not be read from it.
     */
    public function uploadDocumentAction()
    {
        $name = trim((string)$this->request->getPost('name'));
        $data = base64_decode((string)$this->request->getPost('data'), true);
        if (!$this->request->isPost() || $name == '' || empty($data)) {
            return ['result' => 'failed', 'message' => gettext('No document was received.')];
        }
        $file = '/tmp/bergfried_dlp_' . bin2hex(random_bytes(8));
        $old = umask(0077);
        file_put_contents($file, $data);
        umask($old);
        $answer = json_decode((new Backend())->configdpRun('bergfried_htmlfilter fingerprint', [$file], false, 90), true);
        @unlink($file);
        if (empty($answer['print'])) {
            return ['result' => 'failed', 'message' => $answer['error'] ?? gettext('The document can not be read.')];
        }
        Config::getInstance()->lock();
        $node = $this->getModel()->documents->document->Add();
        $node->name = preg_replace('/[^\p{L}\p{N} ._()-]/u', '_', mb_substr($name, 0, 200));
        $node->words = (string)$answer['words'];
        $node->added = date('Y-m-d');
        $node->print = $answer['print'];
        return $this->validateAndSave($node, 'document');
    }

    public function statusAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried_htmlfilter dlp'), true);
        return is_array($data) ? $data : [];
    }
}
