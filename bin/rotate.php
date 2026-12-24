<?php
// Optional: the app does this itself with the first request of each day.
if (PHP_SAPI !== 'cli' && isset($_SERVER['REQUEST_METHOD'])) exit;
$config = require __DIR__ . '/../app/bootstrap.php';
$done = (new PushMyLog\Store\Schema(new PushMyLog\Store\Db($config['db']), $config))->rotate();
echo gmdate('c'), ' ', implode(', ', $done), "\n";
