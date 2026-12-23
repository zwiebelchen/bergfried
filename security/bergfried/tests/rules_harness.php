<?php
/* prints the pf rules that the original classes of OPNsense make of a function: rules_harness.php <core> <plugin.inc> <function> <config.xml> */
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
namespace OPNsense\Core {
    class Config
    {
        public static function getInstance()
        {
            return new self();
        }
        public function object()
        {
            return simplexml_load_file($GLOBALS['argv'][4]);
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
        public function registerTable($name, $persist, $file)
        {
            echo "table {$name}\n";
        }
        public function getInterfaceMapping()
        {
            return ['lan' => ['ifconfig' => ['ipv4' => [['ipaddr' => '192.168.40.1', 'subnetbits' => 24]],
                'ipv6' => [['ipaddr' => '2001:db8:40::1', 'subnetbits' => 64]]]]];
        }
        public function registerAnchor($name, $type, $priority, $placement)
        {
            echo "anchor {$type} {$name} {$placement}\n";
        }
        public function registerDestinationNatRule($priority, $conf)
        {
            echo $priority . ' ' . trim(new \OPNsense\Firewall\ForwardRule($this->map, $conf)) . "\n";
        }
        public function registerFilterRule($priority, $conf)
        {
            echo $priority . ' ' . trim(new \OPNsense\Firewall\FilterRule($this->map, $this->gateways, $conf)) . "\n";
        }
    }
    $argv[3](new Collector());
}
