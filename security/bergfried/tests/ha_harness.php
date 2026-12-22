<?php

/* services a plugin lists, with a made up configuration: ha_harness.php <plugin.inc> <prefix> <config xml> */
namespace OPNsense\Core {
    class Config
    {
        public static $xml;
        public static function getInstance()
        {
            return new self();
        }
        public function object()
        {
            return simplexml_load_string(self::$xml);
        }
    }
}
namespace {
    if (!function_exists('gettext')) {
        function gettext($x)
        {
            return $x;
        }
    }
    \OPNsense\Core\Config::$xml = $argv[3];
    require $argv[1];
    $list = $argv[2] . '_services';
    echo json_encode(array_column($list(), 'configd', 'name'));
}
