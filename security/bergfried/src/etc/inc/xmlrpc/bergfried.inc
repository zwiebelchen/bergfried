<?php

/*
 * Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * High availability: the other firewall tells what it has learned (quarantine, users, data volume) and gets the same from us, see lib/peer.py.
 * Loaded by OPNsense (inc/xmlrpc.inc), only for the user of the synchronisation.
 */
function xmlrpc_publishable_bergfried()
{
    return ['bergfried_state_xmlrpc'];
}

function bergfried_state_xmlrpc($data)
{
    $data = is_array($data) ? ($data['data'] ?? '') : $data;
    if (!is_string($data) || strlen($data) > (32 << 20)) {
        return '';
    }
    $filename = tempnam('/tmp', 'bergfried_state_');
    file_put_contents($filename, $data);
    return (string)(new \OPNsense\Core\Backend())->configdpRun('bergfried peer', [basename($filename)], false, 60);
}
