<?php

/*
 * Receiving side of the central management with the original classes of OPNsense.
 *   php remote_harness.php <opnsense tree> <folder with config.xml> <check|import|state|applied|confirm|rollback> [file or text]
 */

namespace Phalcon\Filter {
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
    $distribution = new OPNsense\Bergfried\Distribution("{$folder}/central");
    $data = in_array($command, ['check', 'import', 'restore']) ? json_decode(file_get_contents($argv[4]), true) : ($argv[4] ?? '');
    echo json_encode(match ($command) {
        'check' => $distribution->import($data, true),
        'import' => $distribution->import($data),
        'restore' => OPNsense\Bergfried\Version::restore($data, 'admin'),
        'plan' => OPNsense\Bergfried\EventException::plan(json_decode($data, true)),
        'exception' => OPNsense\Bergfried\EventException::add(json_decode($data, true), false, 'admin'),
        'exception-wide' => OPNsense\Bergfried\EventException::add(json_decode($data, true), true, 'admin'),
        'state' => $distribution->state(),
        'applied' => $distribution->applied($distribution->state()['time']),
        'confirm' => $distribution->confirm($data),
        'rollback' => $distribution->rollback(time() + (int)$data),
    });
}
