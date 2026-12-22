<?php

/*
 * Validates the settings with the original classes of OPNsense, prints the names of the fields that are wrong.
 *
 *   php model_harness.php <opnsense tree> <directory with config.xml> [a new site as JSON]
 */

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
    [, $tree, $folder] = $argv;
    set_include_path("{$tree}/mvc/app/config:{$tree}/mvc/script:" . get_include_path());
    require_once "{$tree}/mvc/app/library/OPNsense/Autoload/Loader.php";
    $config = include "{$tree}/mvc/app/config/config.php";
    (new OPNsense\Autoload\Loader([
        $config->application->controllersDir, $config->application->modelsDir, $config->application->libraryDir
    ]))->register();
    $config->update('application.configDir', $folder);
    $config->update('application.tempDir', $folder);
    $config->update('application.cacheDir', $folder);
    function wrong($model, $start)
    {
        $result = [];
        foreach ($model->performValidation(true) as $message) {
            $field = (string)$message->getField();
            if (str_starts_with($field, $start)) {
                $parts = explode('.', $field);
                $result[] = end($parts);
            }
        }
        return array_values(array_unique($result));
    }
    $model = new OPNsense\BergfriedWaf\Waf();
    $answer = ['stored' => wrong($model, '')];
    if (!empty($argv[3])) {
        $site = $model->sites->site->Add();
        $names = ['enabled', 'mode', 'paranoia', 'inspect_kb', 'verify'];
        $answer['defaults'] = array_map(fn($x) => (string)$site->$x, $names);
        foreach (json_decode($argv[3], true) as $key => $value) {
            $site->$key = $value;
        }
        $answer['new'] = wrong($model, 'sites.site.' . $site->getAttributes()['uuid']);
    }
    echo json_encode($answer);
}
