#!/usr/local/bin/php
<?php

/*
 * Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * stdin: what this firewall has learned, stdout: the same of the other firewall (System: High Availability: Settings)
 */
require_once 'config.inc';
require_once 'util.inc';
require_once 'XMLRPC_Client.inc';

try {
    $answer = xmlrpc_execute('opnsense.bergfried_state', ['data' => stream_get_contents(STDIN)]);
    echo is_string($answer) ? $answer : '';
} catch (Exception $e) {
    fwrite(STDERR, $e->getMessage());
    exit(1);
}
