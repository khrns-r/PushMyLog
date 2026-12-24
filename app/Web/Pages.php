<?php
namespace PushMyLog\Web;

use flight\Engine;
use PushMyLog\HttpError;
use PushMyLog\Query\Query;
use PushMyLog\Query\QueryError;
use PushMyLog\Store\Clients;
use PushMyLog\Store\Db;
use PushMyLog\Store\LogReader;
use PushMyLog\Store\Schema;

use const PushMyLog\VERSION;

final class Pages
{
    public function __construct(
        private readonly Engine $app,
        private readonly Db $db,
        private readonly array $config,
        private readonly Auth $auth,
        private readonly View $view,
        private readonly Clients $clients,
    ) {
    }

    /** Full page, or only the results when htmx asks. ?before= returns only more rows. */
    public function logs(): void
    {
        $get = $this->app->request()->query;
        $range = TimeRange::read($get, $this->config['retention_days'] + 1);
        [$list, $client] = $this->client($get);
        $text = is_string($get['q']) ? $get['q'] : '';
        $data = [
            'clients' => $list, 'client' => $client, 'q' => $text, 'range' => $range,
            'presets' => TimeRange::presets($this->config['retention_days']),
            'error' => null, 'query' => null, 'page' => null, 'table' => [], 'chart' => null, 'more' => false,
        ];

        if ($client) {
            session_write_close(); // do not block other tabs while searching
            $this->db->limitQueries($this->config['limits']['query_seconds']);
            try {
                $q = $data['query'] = Query::parse($text);
                $read = new LogReader($this->db, (int) $client['id']);
                if ($q->kind === 'rows') {
                    $before = preg_match('/^(\d{1,16})-([0-9A-F]{32})$/i', (string) $get['before'], $m) ? [(int) $m[1], $m[2]] : null;
                    $data['page'] = $read->rows($q, $range->from, $range->to, $before);
                    $data['more'] = $before !== null;
                }
                if (!$data['more']) {
                    if ($q->kind === 'table') {
                        $data['table'] = $read->table($q, $range->from, $range->to);
                    }
                    $data['chart'] = $q->kind === 'series'
                        ? $read->series($q, $range->from, $range->to, $q->by[0] ?? null)
                        : $read->series($q, $range->from, $range->to);
                }
            } catch (QueryError $e) {
                $data['error'] = $e->getMessage();
            } catch (\PDOException $e) {
                if (!Db::isTimeout($e)) {
                    throw $e;
                }
                $data['error'] = 'That search took too long. Pick a shorter time range, or add a filter such as app: or level:.';
            }
        }
        $req = $this->app->request();
        $partial = $req->getHeader('HX-Request') !== '' && $req->getHeader('HX-History-Restore-Request') === '';
        $this->show($data['more'] ? 'partials/rows' : ($partial ? 'partials/results' : 'pages/logs'), $data);
    }

    public function log(string $ts, string $id): void
    {
        [, $client] = $this->client($this->app->request()->query);
        $row = $client ? (new LogReader($this->db, (int) $client['id']))->one((int) $ts, $id) : null;
        if (!$row) {
            throw new HttpError(404, 'That log is no longer stored.');
        }
        $attrs = json_decode($row['attrs'] ?? '', true) ?: [];
        $this->show('partials/detail', ['row' => $row, 'attrs' => self::flatten($attrs)]);
    }

    public function metrics(): void
    {
        $get = $this->app->request()->query;
        $range = TimeRange::read($get, $this->config['metrics_days'] + 1);
        [$list, $client] = $this->client($get);
        $this->show('pages/metrics', [
            'clients' => $list, 'client' => $client, 'range' => $range,
            'presets' => TimeRange::presets($this->config['metrics_days']),
            'charts' => $client ? (new LogReader($this->db, (int) $client['id']))->metrics($range->from, $range->to) : [],
        ]);
    }

    public function clients(?string $newKey = null, ?int $newKeyFor = null): void
    {
        $this->show('pages/clients', [
            'list' => $this->clients->all(), 'newKey' => $newKey, 'newKeyFor' => $newKeyFor,
            'url' => rtrim($this->config['url'], '/'), 'retention' => $this->config['retention_days'],
            'version' => VERSION,
            'warnings' => (new Schema($this->db, $this->config))->warnings(),
        ]);
    }

    public function createClient(): void
    {
        $name = trim($this->post('name'));
        if ($name === '' || mb_strlen($name) > 64) {
            throw new HttpError(422, 'Give the client a name of up to 64 characters.');
        }
        try {
            $id = $this->clients->create($name, $this->quota());
        } catch (\PDOException $e) {
            throw ($e->errorInfo[1] ?? 0) === 1062 ? new HttpError(409, 'A client with that name already exists.') : $e;
        }
        $this->clients($this->clients->addKey($id), $id);
    }

    public function updateClient(string $id): void
    {
        $this->clients->update((int) $id, $this->quota(), $this->post('active') === '1');
        $this->app->redirect('/clients');
    }

    /** Asks for the name, because this removes logs for good. */
    public function deleteClient(string $id): void
    {
        $client = array_column($this->clients->all(), null, 'id')[(int) $id] ?? null;
        if (!$client) {
            throw new HttpError(404, 'That client no longer exists.');
        }
        if (!$client['deleting'] && trim($this->post('confirm')) !== $client['name']) {
            throw new HttpError(422, 'The name does not match, so nothing was deleted.');
        }
        session_write_close();
        $this->clients->delete((int) $id, 15);
        $this->app->redirect('/clients');
    }

    public function addKey(string $id): void
    {
        $this->clients($this->clients->addKey((int) $id), (int) $id);
    }

    public function revokeKey(string $id): void
    {
        $this->clients->revokeKey((int) $id);
        $this->app->redirect('/clients');
    }

    public function loginForm(?string $error = null): void
    {
        $this->show('pages/login', ['error' => $error]);
    }

    public function login(): void
    {
        if ($this->auth->login($this->post('name'), $this->post('password'), $_SERVER['REMOTE_ADDR'] ?? '')) {
            $this->app->redirect('/');
            return;
        }
        $this->app->response()->status(401);
        $this->loginForm('Wrong user name or password.');
    }

    public function logout(): void
    {
        $this->auth->logout();
        $this->app->redirect('/login');
    }

    public function setupForm(): void
    {
        $this->setupOpen();
        $this->show('pages/setup');
    }

    /** First run only: creates the tables and the admin. For hosts without SSH. */
    public function setup(): void
    {
        $this->setupOpen();
        $want = (string) $this->config['setup_key'];
        if (strlen($want) < 16 || !hash_equals($want, $this->post('setup_key'))) {
            sleep(1);
            throw new HttpError(403, 'Wrong setup key. It must match setup_key in config.php and be at least 16 characters.');
        }
        (new Schema($this->db, $this->config))->install();
        Auth::setPassword($this->db, $this->post('name'), $this->post('password'));
        $this->app->redirect('/login');
    }

    private function setupOpen(): void
    {
        try {
            $done = (int) $this->db->value('SELECT COUNT(*) FROM users') > 0;
        } catch (\PDOException $e) {
            if ($e->getCode() !== '42S02') { // anything but "table does not exist yet"
                throw $e;
            }
            $done = false;
        }
        if ($done) {
            throw new HttpError(404, 'Page not found.');
        }
    }

    /** @return array{array,?array} all clients, and the chosen one */
    private function client(iterable|\ArrayAccess $get): array
    {
        $list = array_values(array_filter($this->clients->all(), fn($c) => !$c['deleting']));
        $byId = array_column($list, null, 'id');
        return [$list, $byId[(int) ($get['client'] ?? 0)] ?? $list[0] ?? null];
    }

    private function quota(): int
    {
        return max(1, min(100_000_000, (int) $this->post('quota')));
    }

    private function post(string $k): string
    {
        return is_string($_POST[$k] ?? null) ? $_POST[$k] : '';
    }

    private function show(string $view, array $data = []): void
    {
        echo $this->view->render($view, $data);
    }

    /** {"a":{"b":1}} becomes ["a.b" => "1"], matching how fields are searched. */
    private static function flatten(array $a, string $prefix = ''): array
    {
        $out = [];
        foreach ($a as $k => $v) {
            if (is_array($v) && $v && !array_is_list($v)) {
                $out += self::flatten($v, "$prefix$k.");
            } else {
                $out["$prefix$k"] = is_string($v) ? $v : json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            }
        }
        return $out;
    }
}
