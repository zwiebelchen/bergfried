<?php

/*
 * Runs TlsSetup with the original models of OPNsense, Squid, c-icap and ClamAV.
 * Only configd is replaced: it writes down the commands and gives canned answers.
 *
 *   php setup_harness.php <opnsense tree> <directory with config.xml> <proxy|malware> [answers as JSON]
 */

namespace OPNsense\Core {
    class Backend
    {
        public static $log = [];
        public static $answers = [];

        public function configdRun($event, $detach = false, $timeout = 120, $connect_timeout = 10)
        {
            self::$log[] = $event;
            $answer = self::$answers[$event] ?? 'OK';
            /* a list gives one answer after the other, the last one stays */
            if (is_array($answer)) {
                $answer = count(self::$answers[$event]) > 1 ? array_shift(self::$answers[$event]) : $answer[0];
            }
            return $answer;
        }
    }
}

namespace Phalcon\Filter {
    /* only used for validators of third parties */
    class Validation
    {
        public function validate($data)
        {
            return [];
        }
    }
}

namespace {
    [, $tree, $folder, $command] = $argv;
    set_include_path("{$tree}/mvc/app/config:{$tree}/mvc/script:" . get_include_path());
    require_once "{$tree}/mvc/app/library/OPNsense/Autoload/Loader.php";
    $config = include "{$tree}/mvc/app/config/config.php";
    (new OPNsense\Autoload\Loader([
        $config->application->controllersDir, $config->application->modelsDir, $config->application->libraryDir
    ]))->register();
    $config->update('application.configDir', $folder);
    $config->update('application.tempDir', $folder);
    $config->update('application.cacheDir', $folder);
    OPNsense\Core\Backend::$answers = json_decode($argv[4] ?? '{}', true);
    $result = $command === 'proxy' ? OPNsense\BergfriedTls\TlsSetup::proxy() : OPNsense\BergfriedTls\TlsSetup::malware();
    echo json_encode(['result' => $result, 'log' => OPNsense\Core\Backend::$log, 'state' => OPNsense\BergfriedTls\TlsSetup::state()]);
}
