<?php
use flight\Engine;
use PushMyLog\Guard;
use PushMyLog\HttpError;
use PushMyLog\Ingest\IngestController;
use PushMyLog\Store\Sources;
use PushMyLog\Store\Db;
use PushMyLog\Store\GuardLog;
use PushMyLog\Store\Schema;
use PushMyLog\Web\Auth;
use PushMyLog\Web\Pages;
use PushMyLog\Web\View;

$config = require __DIR__ . '/../app/bootstrap.php';
$db = new Db($config['db']);
flight\net\Request::$allowMethodOverride = false;

// Shippers prove themselves with a key, and a blocked batch would be a lost batch, so the guard skips them.
$machine = preg_match('~^/(ingest|health)(/|\?|$)~i', $_SERVER['REQUEST_URI'] ?? '') === 1;

// Runs $work after the visitor has the answer, also when the guard refused the request.
$after = fn(string $name, callable $work) => register_shutdown_function(function () use ($name, $work) {
    try {
        session_status() === PHP_SESSION_ACTIVE && session_write_close();
        function_exists('fastcgi_finish_request') ? fastcgi_finish_request()
            : (function_exists('litespeed_finish_request') && litespeed_finish_request());
        $work();
    } catch (Throwable $e) {
        error_log("PushMyLog $name: " . $e->getMessage());
    }
});
if (!$machine) {
    $events = [];
    Guard::run($config['guard'], function (array $event) use (&$events, $after, $db, $config) {
        if (!$events) {
            $after('guard log', function () use (&$events, $db, $config) { (new GuardLog($db, $config))->store($events); });
        }
        $events[] = $event;
    });
}

// Upgrade, daily cleanup and size limit.
$cleanup = fn() => $after('cleanup', fn() => (new Schema($db, $config))->maintain());

$app = new Engine();
$app->set('flight.base_url', '/');

$app->map('error', function (Throwable $e) use ($app) {
    $known = $e instanceof HttpError;
    if (!$known) {
        error_log('PushMyLog: ' . $e);
    }
    $status = $known ? $e->status : 500;
    $message = $known ? $e->getMessage() : 'Something went wrong. The details are in the PHP error log.';
    if ($known && $e->retryAfter) {
        header('Retry-After: ' . $e->retryAfter);
    }
    $isApi = str_starts_with($app->request()->url, '/ingest');
    header('Content-Type: ' . ($isApi ? 'application/json' : 'text/html; charset=utf-8'));
    http_response_code($status);
    echo $isApi ? json_encode(['error' => $message])
        : '<!doctype html><meta name="viewport" content="width=device-width"><title>Error</title><p>' . htmlspecialchars($message) . '</p><p><a href="/">Back to logs</a></p>';
    exit;
});
$app->map('notFound', fn() => throw new HttpError(404, 'Page not found.'));

// --- machine endpoints: no session, no cookies
$ingest = function (string $path = '') use ($app, $db, $config, $cleanup) {
    $cleanup(); // also after a refusal, or a full database would never get room again
    $app->json((new IngestController($db, $config))->handle($path, $app->request()->getBody(), $_SERVER, $_GET));
};
$app->route('POST /ingest', fn() => $ingest());
$app->route('POST /ingest/@path', $ingest);
$app->route('GET /health', function () use ($app, $db, $config) {
    try {
        $status = (new Schema($db, $config))->warnings() ? 'warning' : 'ok';
    } catch (PDOException) {
        $status = 'down';
    }
    $app->json(['status' => $status], $status === 'down' ? 503 : 200);
});

// --- pages
$auth = new Auth($db, str_starts_with($config['url'], 'https://'));
$pages = function () use ($app, $db, $config, $auth, $cleanup): Pages {
    foreach (['Content-Security-Policy' => "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
              'X-Content-Type-Options' => 'nosniff', 'Referrer-Policy' => 'no-referrer', 'Cache-Control' => 'no-store'] as $k => $v) {
        header("$k: $v");
    }
    $auth->start();
    $path = parse_url($app->request()->url, PHP_URL_PATH);
    if (!in_array($path, ['/login', '/setup', '/setup/restore', '/mfa'], true) && $auth->user() === null) {
        if ($app->request()->getHeader('HX-Request')) {
            header('HX-Redirect: /login'); // a partial cannot show the login page
        }
        $app->redirect('/login');
        exit;
    }
    if ($auth->user() !== null) {
        (new Schema($db, $config))->upgradeIfNeeded();
        $cleanup();
    }
    if ($app->request()->method === 'POST') {
        $auth->checkCsrf($_POST['csrf'] ?? null);
    }
    $view = new View(['user' => $auth->user(), 'csrf' => $auth->csrf(), 'path' => $path, 'tz' => $config['timezone'], 'version' => PushMyLog\VERSION], $config['timezone']);
    return new Pages($app, $db, $config, $auth, $view, new Sources($db));
};
foreach ([
    'GET /' => 'logs', 'GET /logs/@ts:[0-9]+/@id:[0-9A-Fa-f]{32}' => 'log', 'GET /metrics' => 'metrics',
    'GET /sources' => 'sources', 'POST /sources' => 'createSource', 'POST /sources/@id:[0-9]+' => 'updateSource',
    'POST /sources/@id:[0-9]+/delete' => 'deleteSource',
    'POST /sources/@id:[0-9]+/keys' => 'addKey', 'POST /keys/@id:[0-9]+/revoke' => 'revokeKey',
    'GET /login' => 'loginForm', 'POST /login' => 'login', 'POST /logout' => 'logout',
    'GET /mfa' => 'mfaForm', 'POST /mfa' => 'mfa', 'GET /account' => 'account', 'POST /account/mfa' => 'relinkMfa', 'POST /account/backup' => 'backupLogins',
    'GET /setup' => 'setupForm', 'POST /setup' => 'setup', 'POST /setup/restore' => 'restoreLogins',
] as $route => $method) {
    $app->route($route, fn(...$args) => $pages()->$method(...$args));
}
$app->start();
