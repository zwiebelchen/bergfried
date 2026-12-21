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
 * Selector field: lists everything a policy can match on.
 *
 * Selectors are namespaced strings "<prefix>:<key>":
 *   - custom:<uuid>   custom objects of this model
 *   - <prefix>:<key>  entries of catalog files written by Bergfried
 *                     providers (geoblock, services, applications, ...)
 *
 * Catalog file format (JSON), see docs/ARCHITEKTUR.md:
 *   {"prefix": "country", "label": "Country", "items": {"DE": "Germany"}}
 */
class SelectorField extends BaseListField
{
    /* static catalogs shipped by packages, runtime catalogs written by providers */
    const CATALOG_DIRS = [
        '/usr/local/opnsense/data/bergfried/catalog',
        '/var/db/bergfried/catalog',
    ];

    private static $internalCacheOptionList = null;

    /**
     * collect custom objects from the stored configuration
     * @return array
     */
    private static function customObjects()
    {
        $result = [];
        $cnf = Config::getInstance()->object();
        if (!isset($cnf->OPNsense->Bergfried->objects->object)) {
            return $result;
        }
        foreach ($cnf->OPNsense->Bergfried->objects->object as $node) {
            $uuid = (string)$node->attributes()['uuid'];
            if (!empty($uuid)) {
                $result['custom:' . $uuid] = sprintf('%s: %s', gettext('Object'), (string)$node->name);
            }
        }
        return $result;
    }

    /**
     * collect provider catalogs
     * @return array
     */
    private static function catalogs()
    {
        $result = [];
        foreach (self::CATALOG_DIRS as $dir) {
            foreach (glob($dir . '/*.json') ?: [] as $filename) {
                $data = json_decode(@file_get_contents($filename), true);
                if (
                    !is_array($data) || empty($data['prefix']) || $data['prefix'] == 'custom' ||
                    !preg_match('/^[a-z0-9_]{1,32}$/', $data['prefix']) || !is_array($data['items'] ?? null)
                ) {
                    continue;
                }
                $label = $data['label'] ?? $data['prefix'];
                foreach ($data['items'] as $key => $name) {
                    if (preg_match('/^[a-zA-Z0-9_\-.]{1,128}$/', (string)$key)) {
                        $result[$data['prefix'] . ':' . $key] = sprintf('%s: %s', $label, $name);
                    }
                }
            }
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    protected function actionPostLoadingEvent()
    {
        if (self::$internalCacheOptionList === null) {
            $options = self::catalogs();
            natcasesort($options);
            self::$internalCacheOptionList = array_merge(self::customObjects(), $options);
        }
        $this->internalOptionList = self::$internalCacheOptionList;
    }
}
