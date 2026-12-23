<?php
/* prints the pf rules that the original classes of OPNsense make of the redirections in a plugin file
   usage: nat_harness.php <core> <plugin.inc> <function> */
namespace OPNsense\Firewall {
    class Alias
    {
        public $aliases;
        public function __construct()
        {
            $this->aliases = (object)['alias' => new class {
                public function iterateItems()
                {
                    return [];
                }
            }];
        }
        public function aliasIterator()
        {
            return [];
        }
        public function __call($name, $args)
        {
            return null;
        }
        public static function __callStatic($name, $args)
        {
            return null;
        }
    }
}
namespace {
    spl_autoload_register(function ($class) use ($argv) {
        foreach (['library', 'models'] as $kind) {
            $file = $argv[1] . "/src/opnsense/mvc/app/{$kind}/" . str_replace('\\', '/', $class) . '.php';
            if (is_file($file)) {
                require_once $file;
                return;
            }
        }
    });
    require $argv[2];

    class Collector
    {
        public function __call($name, $args)
        {
        }
        public function registerFilterRule($priority, $conf)
        {
            $gateways = null;
            $mapping = ['openvpn' => ['if' => 'openvpn', 'descr' => 'OpenVPN']];
            echo $priority . ' ' . trim(new \OPNsense\Firewall\FilterRule($mapping, $gateways, $conf)) . "\n";
        }
        public function registerDestinationNatRule($priority, $conf)
        {
            $mapping = ['openvpn' => ['if' => 'openvpn', 'descr' => 'OpenVPN'], 'lan' => ['if' => 'vtnet1', 'descr' => 'LAN']];
            echo new \OPNsense\Firewall\ForwardRule($mapping, $conf);
        }
    }
    $argv[3](new Collector());
}
