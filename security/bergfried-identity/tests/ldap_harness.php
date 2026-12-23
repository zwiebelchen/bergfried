<?php

/*
 * Runs identity_groups.php against directories from a JSON file instead of LDAP:
 *   php ldap_harness.php <script> <base folder> <data.json> [sync|list]
 */

namespace OPNsense\Core {
    class Config
    {
        public static function getInstance()
        {
            return new self();
        }

        public function object()
        {
            return simplexml_load_string($GLOBALS['data']['config']);
        }
    }
}

namespace {
    [, $script, $base, $file] = $argv;
    $data = json_decode(file_get_contents($file), true);
    foreach (['LDAP_OPT_X_TLS_REQUIRE_CERT', 'LDAP_OPT_X_TLS_NEVER', 'LDAP_OPT_X_TLS_HARD', 'LDAP_OPT_X_TLS_CACERTFILE', 'LDAP_OPT_PROTOCOL_VERSION',
        'LDAP_OPT_REFERRALS', 'LDAP_OPT_NETWORK_TIMEOUT', 'LDAP_ESCAPE_FILTER', 'LDAP_DEREF_NEVER', 'LDAP_CONTROL_PAGEDRESULTS'] as $i => $name) {
        defined($name) || define($name, $i);
    }

    function auth_get_authserver($name)
    {
        return $GLOBALS['data']['servers'][$name] ?? null;
    }

    function fake_ldap_set_option(...$args)
    {
        return true;
    }

    function fake_ldap_connect($url)
    {
        foreach ($GLOBALS['data']['servers'] as $name => $server) {
            if (str_contains($url, $server['host'])) {
                return $name;
            }
        }
    }

    function fake_ldap_bind($link, $dn, $password)
    {
        return empty($GLOBALS['data']['servers'][$link]['down']);
    }

    function fake_ldap_error($link)
    {
        return "Can't contact LDAP server";
    }

    function fake_ldap_escape($text, $ignore, $flags)
    {
        return $text;
    }

    function entries($rows)
    {
        $result = ['count' => count($rows)];
        foreach ($rows as $row) {
            $entry = ['dn' => $row['dn'] ?? ''];
            foreach ($row as $key => $value) {
                if ($key != 'dn') {
                    $entry[$key] = ['count' => 1, 0 => $value];
                }
            }
            $result[] = $entry;
        }
        return $result;
    }

    function fake_ldap_read($link, ...$args)
    {
        return [['configurationnamingcontext' => 'CN=Configuration']];
    }

    function fake_ldap_search($link, $base, $filter, ...$args)
    {
        $server = $GLOBALS['data']['servers'][$link];
        if (str_starts_with($base, 'CN=Partitions')) {
            return [['netbiosname' => $server['netbios']]];
        }
        if (str_contains($filter, 'memberOf:')) {
            foreach ($server['groups'] as $name => $members) {
                if (str_contains($filter, "CN={$name},")) {
                    return $members;
                }
            }
        }
        $result = [];
        foreach ($server['groups'] as $name => $members) {
            if (!str_contains($filter, '(cn=') || str_contains(strtolower($filter), '(cn=' . strtolower($name) . ')')) {
                $result[] = ['dn' => "CN={$name}," . $server['ldap_basedn'], 'cn' => $name];
            }
        }
        return $result;
    }

    function fake_ldap_get_entries($link, $rows)
    {
        return entries($rows);
    }

    function fake_ldap_parse_result(...$args)
    {
        return true;
    }

    /* the script itself, only its folder is replaced */
    $code = str_replace("const BASE_DIR = '/var/db/bergfried/identity';", "const BASE_DIR = '{$base}';", file_get_contents($script));
    $code = preg_replace('/^require_once.*$/m', '', $code);
    /* PHP may have the real functions */
    $code = preg_replace('/\bldap_(\w+)\(/', 'fake_ldap_$1(', $code);
    $argv = [$script, $argv[4] ?? 'sync'];
    eval('?>' . preg_replace('/^#!.*\n/', '', $code));
}
