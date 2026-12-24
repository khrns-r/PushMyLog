<?php
use flight\Engine;
use PushMyLog\HttpError;
use PushMyLog\Ingest\IngestController;
use PushMyLog\Store\Clients;
use PushMyLog\Store\Db;
use PushMyLog\Store\Schema;
use PushMyLog\Web\Auth;
use PushMyLog\Web\Pages;
use PushMyLog\Web\View;

$config = require __DIR__ . '/../app/bootstrap.php';
$db = new Db($config['db']);
flight\net\Request::$allowMethodOverride = false;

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
$app->route('POST /ingest/@source', function (string $source) use ($app, $db, $config) {
    $app->json((new IngestController($db, $config))->handle($source, $app->request()->getBody(), $_SERVER, $_GET));
});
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
$pages = function () use ($app, $db, $config, $auth): Pages {
    foreach (['Content-Security-Policy' => "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
              'X-Content-Type-Options' => 'nosniff', 'Referrer-Policy' => 'no-referrer', 'Cache-Control' => 'no-store'] as $k => $v) {
        header("$k: $v");
    }
    $auth->start();
    $path = parse_url($app->request()->url, PHP_URL_PATH);
    if (!in_array($path, ['/login', '/setup'], true) && $auth->user() === null) {
        if ($app->request()->getHeader('HX-Request')) {
            header('HX-Redirect: /login'); // a partial cannot show the login page
        }
        $app->redirect('/login');
        exit;
    }
    if ($app->request()->method === 'POST') {
        $auth->checkCsrf($_POST['csrf'] ?? null);
    }
    $view = new View(['user' => $auth->user(), 'csrf' => $auth->csrf(), 'path' => $path, 'tz' => $config['timezone']], $config['timezone']);
    return new Pages($app, $db, $config, $auth, $view, new Clients($db));
};
foreach ([
    'GET /' => 'logs', 'GET /logs/@ts:[0-9]+/@id:[0-9A-Fa-f]{32}' => 'log', 'GET /metrics' => 'metrics',
    'GET /clients' => 'clients', 'POST /clients' => 'createClient', 'POST /clients/@id:[0-9]+' => 'updateClient',
    'POST /clients/@id:[0-9]+/delete' => 'deleteClient',
    'POST /clients/@id:[0-9]+/keys' => 'addKey', 'POST /keys/@id:[0-9]+/revoke' => 'revokeKey',
    'GET /login' => 'loginForm', 'POST /login' => 'login', 'POST /logout' => 'logout',
    'GET /setup' => 'setupForm', 'POST /setup' => 'setup',
] as $route => $method) {
    $app->route($route, fn(...$args) => $pages()->$method(...$args));
}
$app->start();
