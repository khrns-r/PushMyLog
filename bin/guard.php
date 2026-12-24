<?php
// php bin/guard.php status    what the guard is doing
// php bin/guard.php sync      two-way CrowdSec sync, from cron every minute (only if 'crowdsec' is true)
if (PHP_SAPI !== 'cli' && isset($_SERVER['REQUEST_METHOD'])) exit;
$config = require __DIR__ . '/../app/bootstrap.php';
exit(PushMyLog\Guard::cli($config['guard'], $argv[1] ?? ''));
