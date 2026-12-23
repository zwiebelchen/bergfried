<?php

/*
 * Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * High availability: the other firewall tells how much data everybody has used there, and gets our numbers.
 * Loaded by OPNsense (inc/xmlrpc.inc), only for the user of the synchronisation.
 */
function xmlrpc_publishable_bergfried()
{
    return ['bergfried_usage_xmlrpc'];
}

function bergfried_usage_xmlrpc($data)
{
    $data = is_array($data) ? ($data['data'] ?? '') : $data;
    if (!is_string($data) || strlen($data) > (32 << 20)) {
        return '';
    }
    $filename = tempnam('/tmp', 'bergfried_usage_');
    file_put_contents($filename, $data);
    return (string)(new \OPNsense\Core\Backend())->configdpRun('bergfried quotapeer', [basename($filename)], false, 60);
}
