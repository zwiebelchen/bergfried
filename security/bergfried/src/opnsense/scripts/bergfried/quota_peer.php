#!/usr/local/bin/php
<?php

/*
 * Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * stdin: our data volume, stdout: that of the other firewall (System: High Availability: Settings)
 */
require_once 'config.inc';
require_once 'util.inc';
require_once 'XMLRPC_Client.inc';

try {
    $answer = xmlrpc_execute('opnsense.bergfried_usage', ['data' => stream_get_contents(STDIN)]);
    echo is_string($answer) ? $answer : '';
} catch (Exception $e) {
    fwrite(STDERR, $e->getMessage());
    exit(1);
}
