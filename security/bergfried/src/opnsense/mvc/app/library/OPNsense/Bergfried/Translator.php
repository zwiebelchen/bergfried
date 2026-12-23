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

/**
 * Texts of Bergfried in other languages. English is the first language and always complete; what is missing in
 * another one stays English, what belongs to OPNsense is translated by OPNsense.
 * @package OPNsense\Bergfried
 */
class Translator
{
    const FOLDER = '/usr/local/opnsense/data/bergfried/i18n';

    private $parent;
    private $texts = [];

    /**
     * @param object $parent translator of OPNsense
     * @param string $language for example de_DE
     * @param string $folder one folder per language, in it one file per plugin
     */
    public function __construct($parent, $language, $folder = self::FOLDER)
    {
        $this->parent = $parent;
        $short = strtolower(substr((string)$language, 0, 2));
        if (preg_match('/^[a-z]{2}$/', $short) && $short !== 'en') {
            foreach (glob("{$folder}/{$short}/*.json") ?: [] as $filename) {
                $data = json_decode((string)@file_get_contents($filename), true);
                $this->texts += is_array($data) ? $data : [];
            }
        }
    }

    public function has($text)
    {
        return isset($this->texts[$text]);
    }

    public function _($text, $placeholders = [])
    {
        return $this->texts[$text] ?? $this->parent->_($text, $placeholders);
    }

    /**
     * labels and help of a form, they were already offered to OPNsense
     * @param mixed $node result of getForm() or getFormGrid()
     * @return mixed
     */
    public function form($node)
    {
        if (!is_array($node)) {
            return $node;
        }
        foreach ($node as $key => $value) {
            if (is_array($value)) {
                $node[$key] = $this->form($value);
            } elseif (in_array($key, ['label', 'help', 'hint'], true) && is_string($value) && $this->has($value)) {
                $node[$key] = $this->texts[$value];
            }
        }
        return $node;
    }

    public function __call($name, $arguments)
    {
        return $this->parent->$name(...$arguments);
    }
}
