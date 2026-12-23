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

use OPNsense\Core\Config;

/**
 * An earlier version of the settings of all Bergfried plugins (lib/history.py) becomes the current one.
 * Everything else in the configuration stays as it is.
 */
class Version
{
    /**
     * @return array node of the configuration => its model
     */
    public static function models()
    {
        $result = [];
        $base = dirname(__DIR__);
        foreach (glob("{$base}/Bergfried*/*.xml") as $file) {
            $xml = @simplexml_load_file($file);
            if ($xml !== false && $xml->getName() == 'model' && preg_match('/^\/\/OPNsense\/(Bergfried\w*)$/', (string)$xml->mount, $match)) {
                $result[$match[1]] = 'OPNsense\\' . basename(dirname($file)) . '\\' . basename($file, '.xml');
            }
        }
        return $result;
    }

    /**
     * @param array $data version as lib/history.py has stored it
     * @param string $user who wants it
     * @return array problems, nothing was changed then
     */
    public static function restore($data, $user)
    {
        $config = Config::getInstance();
        $config->lock();
        $models = array_filter(self::models(), 'class_exists');
        $before = $errors = [];
        foreach ($models as $name => $class) {
            $before[$name] = Distribution::messages(['model' => $class]);
        }
        foreach ((array)($data['nodes'] ?? []) as $name => $xml) {
            $source = new \DOMDocument();
            if (!preg_match('/^Bergfried\w*$/', $name) || !is_string($xml) || !@$source->loadXML($xml, LIBXML_NONET) || $source->documentElement->nodeName !== $name) {
                $errors[] = sprintf(gettext('The part %s can not be read.'), $name);
                continue;
            }
            $old = Distribution::node($name, true);
            $old->parentNode->replaceChild($old->ownerDocument->importNode($source->documentElement, true), $old);
        }
        foreach ($models as $name => $class) {
            /* the version may be older than the plugin */
            (new $class())->runMigrations();
            foreach (array_diff_key(Distribution::messages(['model' => $class]), $before[$name]) as $message) {
                /* an interface or a group that does not exist any more */
                $errors[] = $message;
            }
        }
        if (!empty($errors)) {
            $config->forceReload();
            $config->unlock();
            return array_values(array_unique($errors));
        }
        $id = preg_replace('/[^\w]/', '', (string)($data['id'] ?? ''));
        $config->save(['username' => $user, 'description' => "Bergfried: back to version {$id}"]);
        return [];
    }
}
