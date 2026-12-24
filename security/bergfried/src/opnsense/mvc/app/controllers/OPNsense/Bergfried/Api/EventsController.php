<?php

/*
 * Copyright (C) 2026 The Bergfried Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Bergfried\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Bergfried\EventException;
use OPNsense\Core\Backend;

/**
 * Event log (written by "bergfried.py collect"), quarantine
 * @package OPNsense\Bergfried\Api
 */
class EventsController extends ApiControllerBase
{
    const DB = '/var/db/bergfried/events.db';
    const CENTRAL_DB = '/var/db/bergfried/central_events.db';
    const LAYERS = ['pf', 'dns', 'sni', 'url', 'ips', 'dpi', 'av', 'quarantine', 'health', 'behavior', 'device', 'waf', 'dlp', 'cloud', 'sandbox', 'endpoint', 'quota', 'incident'];
    const ACTIONS = ['block', 'pass', 'alert', 'quarantine', 'release'];

    /** the page asks for a firewall or for all of them: the log of the central management */
    private function central()
    {
        return (string)$this->request->get('firewall') !== '' && is_file(self::CENTRAL_DB);
    }

    private function open()
    {
        $file = $this->central() ? self::CENTRAL_DB : self::DB;
        if (!is_file($file)) {
            return null;
        }
        $db = new \SQLite3($file, SQLITE3_OPEN_READONLY);
        $db->busyTimeout(5000);
        return $db;
    }

    /**
     * the query of a request: period, layer, action, free text
     * @return array [where, params]
     */
    private function filter()
    {
        $hours = max(1, min(24 * 365, (int)($this->request->get('hours') ?: 24)));
        $where = ['time >= :since'];
        $params = [':since' => time() - $hours * 3600];
        $firewall = (string)$this->request->get('firewall');
        if ($this->central() && $firewall !== '*') {
            $where[] = 'firewall = :firewall';
            $params[':firewall'] = $firewall;
        }
        $layer = (string)$this->request->get('layer');
        if (in_array($layer, self::LAYERS)) {
            $where[] = 'layer = :layer';
            $params[':layer'] = $layer;
        }
        $action = (string)$this->request->get('action');
        if (in_array($action, self::ACTIONS)) {
            $where[] = 'action = :action';
            $params[':action'] = $action;
        }
        $text = trim((string)($this->request->get('searchPhrase') ?? $this->request->get('text')));
        if ($text !== '') {
            $where[] = '(src LIKE :text OR user LIKE :text OR dst LIKE :text OR policy LIKE :text OR detail LIKE :text)';
            $params[':text'] = '%' . $text . '%';
        }
        return [implode(' AND ', $where), $params];
    }

    private static function bind($statement, $params)
    {
        foreach ($params as $key => $value) {
            $statement->bindValue($key, $value);
        }
        return $statement->execute();
    }

    /**
     * bootgrid search: current, rowCount, searchPhrase, plus hours, layer, action
     */
    public function searchAction()
    {
        $current = max(1, (int)($this->request->get('current') ?: 1));
        $count = (int)($this->request->get('rowCount') ?: 50);
        $count = $count < 1 ? 1000 : min(1000, $count);
        $result = ['current' => $current, 'rowCount' => $count, 'total' => 0, 'rows' => []];
        $db = $this->open();
        if ($db === null) {
            return $result;
        }
        [$where, $params] = $this->filter();
        $result['total'] = (int)self::bind($db->prepare("SELECT COUNT(*) FROM events WHERE {$where}"), $params)
            ->fetchArray(SQLITE3_NUM)[0];
        $rows = self::bind($db->prepare(
            "SELECT * FROM events WHERE {$where} ORDER BY time DESC, id DESC LIMIT " . (int)$count .
            ' OFFSET ' . (int)(($current - 1) * $count)
        ), $params);
        while (($row = $rows->fetchArray(SQLITE3_ASSOC)) !== false) {
            $row['time'] = date('Y-m-d H:i:s', (int)$row['time']);
            $result['rows'][] = $row;
        }
        $db->close();
        return $result;
    }

    /**
     * firewalls in the central log, empty when there is none
     */
    public function firewallsAction()
    {
        $data = is_file(self::CENTRAL_DB) ? json_decode((new Backend())->configdRun('bergfried centrallog'), true) : [];
        return ['rows' => is_array($data) ? $data : []];
    }

    /** a name from outside that begins like a formula must not become one in a spreadsheet */
    private static function cell($value)
    {
        return is_string($value) && preg_match('/^[=+\-@\t\r]/', $value) ? "'" . $value : $value;
    }

    /**
     * CSV of the current filter (at most 100000 rows)
     */
    public function exportAction()
    {
        $db = $this->open();
        $this->response->setContentType('text/csv');
        $this->response->setRawHeader('Content-Disposition: attachment; filename=bergfried-events.csv');
        $out = fopen('php://temp', 'w+');
        $first = $this->central() ? ['firewall'] : [];
        fputcsv($out, array_merge($first, ['time', 'layer', 'action', 'policy', 'src', 'user', 'dst', 'dport', 'proto', 'detail', 'severity']));
        if ($db !== null) {
            [$where, $params] = $this->filter();
            $rows = self::bind($db->prepare(
                "SELECT " . ($first ? "firewall, " : "") . "time, layer, action, policy, src, user, dst, dport, proto, detail, severity FROM events " .
                "WHERE {$where} ORDER BY time DESC LIMIT 100000"
            ), $params);
            while (($row = $rows->fetchArray(SQLITE3_ASSOC)) !== false) {
                $row['time'] = date('c', (int)$row['time']);
                fputcsv($out, array_map([self::class, 'cell'], array_values($row)));
            }
            $db->close();
        }
        rewind($out);
        $this->response->setContent(stream_get_contents($out));
        fclose($out);
    }

    /** entry of the log of this firewall, the page only sends its number */
    private function event($id)
    {
        if (!is_file(self::DB)) {
            return null;
        }
        $db = new \SQLite3(self::DB, SQLITE3_OPEN_READONLY);
        $db->busyTimeout(5000);
        $row = self::bind($db->prepare('SELECT * FROM events WHERE id = :id'), [':id' => (int)$id])->fetchArray(SQLITE3_ASSOC);
        $db->close();
        return $row ?: null;
    }

    /**
     * something harmless was blocked: what would the exception be (GET), make it (POST)
     */
    public function exceptionAction($id = null)
    {
        $event = $this->event($id);
        if ($event === null) {
            return ['result' => 'failed', 'kind' => 'none'];
        }
        if (!$this->request->isPost()) {
            return EventException::plan($event);
        }
        $this->throwReadOnly();
        $result = EventException::add($event, $this->request->getPost('wide') == '1', $this->getUserName());
        if ($result['result'] != 'saved') {
            return $result;
        }
        $backend = new Backend();
        if ($result['kind'] == 'site') {
            /* the filter reads its settings again within seconds */
            $backend->configdRun('template reload OPNsense/BergfriedHtmlFilter');
            $output = trim($backend->configdRun('bergfried_htmlfilter apply', false, 600));
        } else {
            $backend->configdRun('template reload OPNsense/Bergfried');
            $output = trim($backend->configdRun('bergfried compile', false, 300));
            if ($result['kind'] == 'address') {
                $backend->configdRun('filter reload');
            }
            if (strpos($output, 'dns changed') !== false) {
                $backend->configdRun('unbound dnsbl', true);
            }
            if (strpos($output, 'sni changed') !== false) {
                $backend->configdRun('ids reload', true);
            }
        }
        $result['applied'] = strpos($output, 'OK') === 0;
        return $result;
    }

    public function quarantineAction()
    {
        $data = json_decode((new Backend())->configdRun('bergfried quarantine'), true);
        $rows = [];
        foreach (is_array($data) ? $data : [] as $address => $host) {
            $rows[] = [
                'address' => $address,
                'user' => $host['user'] ?? '',
                'reason' => $host['reason'] ?? '',
                'since' => date('Y-m-d H:i', (int)($host['since'] ?? 0)),
                'until' => date('Y-m-d H:i', (int)($host['until'] ?? 0)),
            ];
        }
        return ['rows' => $rows];
    }

    public function releaseAction()
    {
        $address = (string)$this->request->getPost('address');
        if (!$this->request->isPost() || filter_var($address, FILTER_VALIDATE_IP) === false) {
            return ['status' => 'failed'];
        }
        $data = json_decode((new Backend())->configdpRun('bergfried release', [$address]), true);
        return ['status' => !empty($data['released']) ? 'ok' : 'failed'];
    }
}
