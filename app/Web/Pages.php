<?php
namespace PushMyLog\Web;

use flight\Engine;
use PushMyLog\Guard;
use PushMyLog\HttpError;
use PushMyLog\Level;
use PushMyLog\Query\Query;
use PushMyLog\Query\QueryError;
use PushMyLog\Store\Sources;
use PushMyLog\Store\Db;
use PushMyLog\Store\LoginBackup;
use PushMyLog\Store\LogReader;
use PushMyLog\Store\Schema;
use PushMyLog\SourceType;

final class Pages
{
    public function __construct(
        private readonly Engine $app,
        private readonly Db $db,
        private readonly array $config,
        private readonly Auth $auth,
        private readonly View $view,
        private readonly Sources $sources,
    ) {
    }

    /** Full page, or only the results when htmx asks. ?before= returns only more rows, as JSON. */
    public function logs(): void
    {
        $get = $this->app->request()->query;
        $range = TimeRange::read($get, $this->config['retention_days'] + 1);
        [$list, $source] = $this->source($get);
        $text = is_string($get['q']) ? $get['q'] : '';
        $data = [
            'sources' => $list, 'source' => $source, 'q' => $text, 'range' => $range,
            'presets' => TimeRange::presets($this->config['retention_days']),
            'error' => null, 'query' => null, 'page' => null, 'table' => [], 'chart' => null, 'more' => false,
        ];

        if ($source) {
            session_write_close(); // do not block other tabs while searching
            $this->db->limitQueries($this->config['limits']['query_seconds']);
            try {
                $q = $data['query'] = Query::parse($text);
                $read = new LogReader($this->db, (int) $source['id']);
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
        $wantsMore = is_string($get['before']) && $get['before'] !== '';
        if ($data['more'] || ($wantsMore && $data['error'] !== null)) {
            $this->app->json($data['error'] === null ? $this->logRows($data['page'], $source, $text, $range) : ['error' => $data['error']],
                $data['error'] === null ? 200 : 422, true, 'utf-8', JSON_INVALID_UTF8_SUBSTITUTE);
            return;
        }
        if ($data['page']) {
            $data['logRows'] = $this->logRows($data['page'], $source, $text, $range);
        }
        $partial = $req->getHeader('HX-Request') !== '' && $req->getHeader('HX-History-Restore-Request') === '';
        $this->show($partial ? 'partials/results' : 'pages/logs', $data);
    }

    /** One page of the log list for the table in the browser, and the address of the next one. */
    private function logRows(array $page, array $source, string $text, TimeRange $range): array
    {
        $last = end($page['rows']);
        return [
            'source' => (int) $source['id'],
            'rows' => array_map(fn(array $r) => [
                'key' => "$r[ts]/$r[id]", 'time' => $this->view->when($r['ts']),
                'level' => Level::name((int) $r['level']), 'group' => Level::group((int) $r['level']),
                'host' => $r['host'], 'app' => $r['app'], 'message' => $r['message'],
            ], $page['rows']),
            'more' => $page['more'] && $last ? '/?' . http_build_query([
                'source' => $source['id'], 'q' => $text, 'from' => $range->from, 'to' => $range->to, 'before' => "$last[ts]-$last[id]",
            ]) : null,
        ];
    }

    public function log(string $ts, string $id): void
    {
        [, $source] = $this->source($this->app->request()->query);
        $row = $source ? (new LogReader($this->db, (int) $source['id']))->one((int) $ts, $id) : null;
        if (!$row) {
            throw new HttpError(404, 'That log is no longer stored.');
        }
        $attrs = json_decode($row['attrs'] ?? '', true) ?: [];
        $this->show('partials/detail', ['row' => $row, 'attrs' => self::flatten($attrs)]);
    }

    public function metrics(): void
    {
        $get = $this->app->request()->query;
        $range = TimeRange::read($get, $this->config['retention_days'] + 1);
        [$list, $source] = $this->source($get);
        $this->show('pages/metrics', [
            'sources' => $list, 'source' => $source, 'range' => $range,
            'presets' => TimeRange::presets($this->config['retention_days']),
            'charts' => $source ? (new LogReader($this->db, (int) $source['id']))->metrics($range->from, $range->to) : [],
        ]);
    }

    public function sources(?string $newKey = null, ?int $newKeyFor = null): void
    {
        $schema = new Schema($this->db, $this->config);
        $this->show('pages/sources', [
            'list' => $this->sources->all(), 'newKey' => $newKey, 'newKeyFor' => $newKeyFor,
            'url' => rtrim($this->config['url'], '/'), 'retention' => $this->config['retention_days'],
            'types' => SourceType::options(), 'guard' => Guard::summary(),
            'warnings' => $schema->warnings(), 'size' => $schema->size(), 'maxMb' => $this->config['max_db_mb'],
        ]);
    }

    public function createSource(): void
    {
        $name = trim($this->post('name'));
        if ($name === '' || mb_strlen($name) > 64) {
            throw new HttpError(422, 'Give the source a name of up to 64 characters.');
        }
        try {
            $id = $this->sources->create($name, $this->type(), $this->quota());
        } catch (\PDOException $e) {
            throw ($e->errorInfo[1] ?? 0) === 1062 ? new HttpError(409, 'A source with that name already exists.') : $e;
        }
        $this->sources($this->sources->addKey($id), $id);
    }

    public function updateSource(string $id): void
    {
        $type = $this->sources->isBuiltIn((int) $id) ? SourceType::GUARD : $this->type(true);
        $this->sources->update((int) $id, $type, $this->quota(), $this->post('active') === '1');
        $this->app->redirect('/sources');
    }

    /** Asks for the name, because this removes logs for good. */
    public function deleteSource(string $id): void
    {
        $source = array_column($this->sources->all(), null, 'id')[(int) $id] ?? null;
        if (!$source) {
            throw new HttpError(404, 'That source no longer exists.');
        }
        $this->refuseBuiltIn((int) $id);
        if (!$source['deleting'] && trim($this->post('confirm')) !== $source['name']) {
            throw new HttpError(422, 'The name does not match, so nothing was deleted.');
        }
        session_write_close();
        $this->sources->delete((int) $id, 15);
        $this->app->redirect('/sources');
    }

    public function addKey(string $id): void
    {
        $this->refuseBuiltIn((int) $id);
        $this->sources($this->sources->addKey((int) $id), (int) $id);
    }

    private function refuseBuiltIn(int $id): void
    {
        if ($this->sources->isBuiltIn($id)) {
            throw new HttpError(422, 'This source belongs to the guard. Untick "Accept logs" to pause it.');
        }
    }

    public function revokeKey(string $id): void
    {
        $this->sources->revokeKey((int) $id);
        $this->app->redirect('/sources');
    }

    public function loginForm(?string $error = null): void
    {
        if ($this->needsSetup()) {
            $this->app->redirect('/setup');
            return;
        }
        $this->show('pages/login', ['error' => $error]);
    }

    public function login(): void
    {
        if ($this->needsSetup()) {
            $this->app->redirect('/setup');
            return;
        }
        (new Schema($this->db, $this->config))->upgradeIfNeeded();
        if ($this->auth->login($this->post('name'), $this->post('password'), $_SERVER['REMOTE_ADDR'] ?? '')) {
            $this->app->redirect('/mfa');
            return;
        }
        Guard::event('login_fail', 20);
        $this->app->response()->status(401);
        $this->loginForm('Wrong user name or password.');
    }

    /** Step two of the login: asks for a code, or links an authenticator app first. */
    public function mfaForm(?string $error = null): void
    {
        $name = $this->auth->pending();
        if ($name === null) {
            $this->app->redirect($this->auth->user() === null ? '/login' : '/');
            return;
        }
        $secret = $this->auth->newSecret();
        $this->show('pages/mfa', [
            'error' => $error, 'secret' => $secret,
            'uri' => $secret === null ? null : Totp::uri($secret, $name, (string) parse_url($this->config['url'], PHP_URL_HOST)),
        ]);
    }

    public function mfa(): void
    {
        $codes = $this->auth->secondStep($this->post('code'), $_SERVER['REMOTE_ADDR'] ?? '');
        if ($codes === null) {
            Guard::event('login_fail', 20);
            $this->app->response()->status(401);
            $this->mfaForm('Wrong code, or it was already used. Wait for the next one. If it keeps failing, check the time on your phone.');
            return;
        }
        Guard::reset();
        $codes ? $this->show('pages/recovery', ['codes' => $codes]) : $this->app->redirect('/');
    }

    public function account(?string $error = null): void
    {
        $this->show('pages/account', ['error' => $error, 'left' => $this->auth->recoveryCodesLeft()]);
    }

    public function relinkMfa(): void
    {
        if ($this->auth->relink($this->post('password'), $_SERVER['REMOTE_ADDR'] ?? '')) {
            $this->app->redirect('/mfa');
            return;
        }
        Guard::event('login_fail', 20);
        $this->app->response()->status(401);
        $this->account('Wrong password.');
    }

    /** Downloads the logins, to restore them on /setup after the database was rebuilt. */
    public function backupLogins(): void
    {
        if (!$this->auth->confirm($this->post('password'), $_SERVER['REMOTE_ADDR'] ?? '')) {
            Guard::event('login_fail', 20);
            $this->app->response()->status(401);
            $this->account('Wrong password.');
            return;
        }
        $text = $this->loginBackup()->export();
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="pushmylog-logins-' . gmdate('Y-m-d') . '.txt"');
        echo $text;
    }

    private function loginBackup(): LoginBackup
    {
        return new LoginBackup($this->db, (string) ($this->config['setup_key'] ?? ''));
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
        $this->checkSetupKey();
        (new Schema($this->db, $this->config))->install();
        Auth::setPassword($this->db, $this->post('name'), $this->post('password'));
        $this->auth->begin($this->post('name'), true);
        $this->app->redirect('/mfa');
    }

    /** First run only, instead of setup(): creates the tables and brings back the logins from a backup. */
    public function restoreLogins(): void
    {
        $this->checkSetupKey();
        $file = $_FILES['backup'] ?? [];
        if (($file['error'] ?? null) !== UPLOAD_ERR_OK || $file['size'] > 1048576) {
            throw new HttpError(422, 'Choose the login backup file.');
        }
        (new Schema($this->db, $this->config))->install();
        $this->loginBackup()->import((string) file_get_contents($file['tmp_name']));
        $this->app->redirect('/login');
    }

    private function checkSetupKey(): void
    {
        $this->setupOpen();
        $want = (string) $this->config['setup_key'];
        if (strlen($want) < 16 || !hash_equals($want, $this->post('setup_key'))) {
            Guard::event('setup_fail', 20);
            sleep(1);
            throw new HttpError(403, 'Wrong setup key. It must match setup_key in config.php and be at least 16 characters.');
        }
    }

    private function setupOpen(): void
    {
        if (!$this->needsSetup()) {
            throw new HttpError(404, 'Page not found.');
        }
    }

    private function needsSetup(): bool
    {
        try {
            return (int) $this->db->value('SELECT COUNT(*) FROM users') === 0;
        } catch (\PDOException $e) {
            if ($e->getCode() !== '42S02') { // anything but "table does not exist yet"
                throw $e;
            }
            return true;
        }
    }

    /** @return array{array,?array} all sources, and the chosen one */
    private function source(iterable|\ArrayAccess $get): array
    {
        $list = array_values(array_filter($this->sources->all(), fn($c) => !$c['deleting']));
        $byId = array_column($list, null, 'id');
        return [$list, $byId[(int) ($get['source'] ?? 0)] ?? $list[0] ?? null];
    }

    private function type(bool $existing = false): string
    {
        $type = $this->post('type');
        if (!isset(SourceType::options($existing ? SourceType::AUTO : '')[$type])) {
            throw new HttpError(422, 'Choose what kind of logs this source sends.');
        }
        return $type;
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
