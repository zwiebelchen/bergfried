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
 * Settings that come from a central firewall (page Central management there).
 * What came from there is replaced as a whole, own entries of this firewall stay.
 */
class Distribution
{
    const FOLDER = '/var/db/bergfried/central';

    /**
     * What may come from outside. "lists": entries, identified by their UUID, "nodes": settings, replaced completely.
     * lib/central.py has the same list, but this one decides.
     */
    const PARTS = [
        'rules' => [
            'node' => 'Bergfried', 'model' => 'OPNsense\Bergfried\Bergfried',
            'lists' => ['objects/object', 'security/policy', 'policies/policy']
        ],
        'protection' => [
            'node' => 'Bergfried', 'model' => 'OPNsense\Bergfried\Bergfried',
            'nodes' => ['enforce', 'threat', 'quarantine', 'behavior', 'logging']
        ],
        'htmlfilter' => ['node' => 'BergfriedHtmlFilter', 'model' => 'OPNsense\BergfriedHtmlFilter\HtmlFilter', 'nodes' => ['*']],
        'dlp' => ['node' => 'BergfriedDlp', 'model' => 'OPNsense\BergfriedHtmlFilter\Dlp', 'nodes' => ['*']],
        'quota' => ['node' => 'BergfriedQuota', 'model' => 'OPNsense\Bergfried\Quota', 'nodes' => ['*']],
        'cloud' => ['node' => 'BergfriedCloud', 'model' => 'OPNsense\BergfriedHtmlFilter\Cloud', 'nodes' => ['*']],
    ];

    private $folder;
    private static $rounds = 0;

    public function __construct($folder = self::FOLDER)
    {
        $this->folder = $folder;
    }

    private function read($name)
    {
        $data = json_decode(@file_get_contents("{$this->folder}/{$name}") ?: '', true);
        return is_array($data) ? $data : [];
    }

    private function write($name, $data)
    {
        if (!is_dir($this->folder)) {
            mkdir($this->folder, 0700, true);
        }
        $old = umask(0077);
        file_put_contents("{$this->folder}/{$name}.tmp", json_encode($data));
        umask($old);
        rename("{$this->folder}/{$name}.tmp", "{$this->folder}/{$name}");
    }

    /**
     * @return \DOMElement|null node below OPNsense in the configuration in memory
     */
    public static function node($path, $create = false)
    {
        $node = dom_import_simplexml(Config::getInstance()->object());
        foreach (explode('/', 'OPNsense/' . $path) as $name) {
            $found = null;
            foreach ($node->childNodes as $child) {
                if ($child->nodeName == $name) {
                    $found = $child;
                    break;
                }
            }
            if ($found === null) {
                if (!$create) {
                    return null;
                }
                $found = $node->appendChild($node->ownerDocument->createElement($name));
            }
            $node = $found;
        }
        return $node;
    }

    private static function elements($node)
    {
        return $node === null ? [] : array_values(array_filter(iterator_to_array($node->childNodes), fn($x) => $x instanceof \DOMElement));
    }

    public static function messages($part)
    {
        $result = [];
        $class = $part['model'];
        $model = new $class();
        /* the test for names that exist twice remembers the names until this counter of the model has another value */
        for ($i = 0; $i < self::$rounds; $i++) {
            $model->performValidation();
        }
        self::$rounds++;
        foreach ($model->performValidation(true) as $message) {
            $field = (string)$message->getField();
            /* name the entry, nobody knows UUIDs by heart */
            $parts = explode('.', $field);
            $last = array_pop($parts);
            $entry = $model->getNodeByReference(implode('.', $parts));
            $name = $entry !== null ? trim((string)$entry->name ?: (string)$entry->description) : '';
            $result[$field . $message->getMessage()] = ($name != '' ? "{$name}, " : '') . "{$last}: " . $message->getMessage();
        }
        return $result;
    }

    /** interfaces have other names on every firewall: ['lan' => 'opt2'] */
    private static function rename($node, $names)
    {
        foreach ((new \DOMXPath($node->ownerDocument))->query('.//*[not(*)]', $node) as $field) {
            if ($field->nodeName == 'interfaces' || str_ends_with($field->nodeName, '_interfaces')) {
                $field->nodeValue = implode(',', array_map(fn($x) => $names[$x] ?? $x, explode(',', $field->nodeValue)));
            } elseif ($field->nodeName == 'network' && isset($names[$field->nodeValue])) {
                /* the network of an interface */
                $field->nodeValue = $names[$field->nodeValue];
            }
        }
    }

    private static function digest($received)
    {
        $text = '';
        foreach (self::PARTS as $key => $part) {
            foreach ($received['parts'][$key] ?? [] as $path => $uuids) {
                if (is_array($uuids)) {
                    foreach (self::elements(self::node(dirname("{$part['node']}/{$path}"))) as $item) {
                        if (in_array($item->getAttribute('uuid'), $uuids)) {
                            $text .= $item->C14N();
                        }
                    }
                } else {
                    $node = self::node($path == '*' ? $part['node'] : "{$part['node']}/{$path}");
                    $text .= $node === null ? '' : $node->C14N();
                }
            }
        }
        /* OPNsense writes the same settings with other blanks and leaves empty fields out */
        $text = preg_replace(['/>\s+</', '/<(\w+)><\/\1>/'], ['><', ''], $text);
        return hash('sha256', $text);
    }

    /**
     * change the configuration in memory
     * @return array [what was received, problems]
     */
    private function merge($data)
    {
        $before = $this->read('received.json');
        $received = ['parts' => []];
        $errors = $known = [];
        $names = array_filter((array)($data['interfaces'] ?? []), 'is_string');
        foreach (self::PARTS as $key => $part) {
            if (class_exists($part['model'])) {
                $known[$key] = self::messages($part);
            }
        }
        foreach ((array)($data['parts'] ?? []) as $key => $content) {
            $part = self::PARTS[$key] ?? null;
            if ($part === null || !is_string($content['xml'] ?? null)) {
                $errors[] = sprintf(gettext('This version does not know the part %s.'), $key);
                continue;
            }
            if (!isset($known[$key])) {
                $errors[] = sprintf(gettext('The plugin for the part %s is not installed here.'), $key);
                continue;
            }
            /* of the plugin, not of the settings: there may be none yet */
            $file = (new \ReflectionClass($part['model']))->getFileName();
            if ((string)simplexml_load_file(substr($file, 0, -4) . '.xml')->version !== ($content['version'] ?? '')) {
                $errors[] = sprintf(gettext('The part %s comes from another version, install the same version on both firewalls.'), $key);
                continue;
            }
            $source = new \DOMDocument();
            if (stripos($content['xml'], '<!DOCTYPE') !== false || !@$source->loadXML($content['xml'], LIBXML_NONET)) {
                $errors[] = sprintf(gettext('The part %s can not be read.'), $key);
                continue;
            }
            self::rename($source->documentElement, $names);
            $find = function ($path) use ($source) {
                $node = $source->documentElement;
                foreach ($path == '*' ? [] : explode('/', $path) as $name) {
                    $node = array_values(array_filter(self::elements($node), fn($x) => $x->nodeName == $name))[0] ?? null;
                    if ($node === null) {
                        return null;
                    }
                }
                return $node;
            };
            foreach ($part['lists'] ?? [] as $path) {
                $target = self::node(dirname("{$part['node']}/{$path}"), true);
                $new = array_filter(self::elements($find(dirname($path))), fn($x) => $x->nodeName == basename($path)
                    && preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/', $x->getAttribute('uuid')));
                $uuids = array_values(array_map(fn($x) => $x->getAttribute('uuid'), $new));
                $gone = array_merge($uuids, (array)($before['parts'][$key][$path] ?? []));
                foreach (self::elements($target) as $item) {
                    if (in_array($item->getAttribute('uuid'), $gone)) {
                        $target->removeChild($item);
                    }
                }
                foreach ($new as $item) {
                    $target->appendChild($target->ownerDocument->importNode($item, true));
                }
                $received['parts'][$key][$path] = $uuids;
            }
            foreach ($part['nodes'] ?? [] as $path) {
                $item = $find($path);
                if ($item === null) {
                    continue;
                }
                $old = self::node($path == '*' ? $part['node'] : "{$part['node']}/{$path}", true);
                $old->parentNode->replaceChild($old->ownerDocument->importNode($item, true), $old);
                $received['parts'][$key][$path] = true;
            }
        }
        /* parts that do not come any more: their entries go, settings stay as they are */
        foreach ($before['parts'] ?? [] as $key => $paths) {
            foreach (isset($data['parts'][$key]) ? [] : $paths as $path => $uuids) {
                foreach (is_array($uuids) ? self::elements(self::node(dirname(self::PARTS[$key]['node'] . '/' . $path))) : [] as $item) {
                    if (in_array($item->getAttribute('uuid'), $uuids)) {
                        $item->parentNode->removeChild($item);
                    }
                }
            }
        }
        if (empty($errors)) {
            foreach ($known as $key => $old) {
                /* what was wrong here before is none of our business */
                foreach (array_diff_key(self::messages(self::PARTS[$key]), $old) as $message) {
                    $errors[$message] = $message;
                }
            }
        }
        return [$received, array_values($errors)];
    }

    /**
     * @param array $data of the central firewall
     * @param bool $dry only check
     * @return array problems
     */
    public function import($data, $dry = false)
    {
        $config = Config::getInstance();
        $config->lock();
        $previous = [];
        foreach (self::PARTS as $part) {
            $node = self::node($part['node']);
            $previous[$part['node']] = $node === null ? '' : $node->ownerDocument->saveXML($node);
        }
        list($received, $errors) = $this->merge($data);
        if ($dry || !empty($errors)) {
            /* forget the changes */
            $config->forceReload();
            $config->unlock();
            return $errors;
        }
        /* a second transfer before the first one was confirmed: go back to the state before both */
        $pending = $this->read('pending.json');
        $this->write('pending.json', [
            'nodes' => $pending['nodes'] ?? $previous, 'received' => $pending['received'] ?? $this->read('received.json'),
            'until' => time() + max(60, min(900, (int)($data['confirm'] ?? 300)))
        ]);
        $manager = preg_replace('/[^\w.:-]/', '', (string)($data['manager'] ?? ''));
        $received += ['id' => preg_replace('/[^\w.-]/', '', (string)($data['id'] ?? '')), 'manager' => $manager, 'time' => time()];
        $received['digest'] = self::digest($received);
        $config->save(['username' => 'bergfried', 'description' => "Bergfried: version {$received['id']} of the central firewall {$manager}"]);
        $this->write('received.json', $received);
        return [];
    }

    /**
     * the settings received at this time are in use now
     */
    public function applied($time)
    {
        $received = $this->read('received.json');
        if (($received['time'] ?? 0) === $time) {
            $this->write('received.json', ['applied' => true] + $received);
        }
    }

    /**
     * the central firewall still reaches this one
     */
    public function confirm($id)
    {
        $received = $this->read('received.json');
        /* only when the new rules are in use the connection proves anything */
        if (($received['id'] ?? '') !== $id || empty($received['applied'])) {
            return false;
        }
        @unlink("{$this->folder}/pending.json");
        return true;
    }

    /**
     * Nobody has confirmed: the new settings may have cut the connection.
     * @return bool settings were taken back
     */
    public function rollback($now = null)
    {
        $pending = $this->read('pending.json');
        if (empty($pending) || $pending['until'] > ($now ?? time())) {
            return false;
        }
        $config = Config::getInstance();
        $config->lock();
        foreach ($pending['nodes'] as $name => $xml) {
            $old = self::node($name, true);
            if ($xml == '') {
                $old->parentNode->removeChild($old);
                continue;
            }
            $source = new \DOMDocument();
            $source->loadXML($xml, LIBXML_NONET);
            $old->parentNode->replaceChild($old->ownerDocument->importNode($source->documentElement, true), $old);
        }
        $config->save(['username' => 'bergfried', 'description' => 'Bergfried: the central firewall has not confirmed, previous settings']);
        $this->write('received.json', $pending['received']);
        unlink("{$this->folder}/pending.json");
        return true;
    }

    /**
     * for the central firewall
     */
    public function state()
    {
        $received = $this->read('received.json');
        return [
            'id' => $received['id'] ?? '', 'manager' => $received['manager'] ?? '', 'time' => $received['time'] ?? 0,
            'changed' => !empty($received['digest']) && self::digest($received) !== $received['digest'],
            'pending' => is_file("{$this->folder}/pending.json")
        ];
    }
}
