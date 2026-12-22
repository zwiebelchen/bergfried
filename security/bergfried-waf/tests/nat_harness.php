<?php
/* prints the pf rules that the original classes of OPNsense make of the plugin: nat_harness.php <core> <plugin.inc> */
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
        private $map = ['wan' => ['if' => 'vtnet0', 'descr' => 'WAN'], 'lan' => ['if' => 'vtnet1', 'descr' => 'LAN']];
        private $gateways;
        public function registerDestinationNatRule($priority, $conf)
        {
            echo $priority . ' ' . trim(new \OPNsense\Firewall\ForwardRule($this->map, $conf)) . "\n";
        }
        public function registerFilterRule($priority, $conf)
        {
            echo $priority . ' ' . trim(new \OPNsense\Firewall\FilterRule($this->map, $this->gateways, $conf)) . "\n";
        }
    }
    bergfried_waf_firewall(new Collector());
}
