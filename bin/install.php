<?php
// Creates or updates the tables, then sets an admin password:  php bin/install.php [user]
if (PHP_SAPI !== 'cli') exit;
$config = require __DIR__ . '/../app/bootstrap.php';
$db = new PushMyLog\Store\Db($config['db']);
(new PushMyLog\Store\Schema($db, $config))->install();
echo "Tables are ready.\n";
if ($name = $argv[1] ?? null) {
    $pass = getenv('PML_PASSWORD') ?: readline("New password for $name (shown as you type): ");
    PushMyLog\Web\Auth::setPassword($db, $name, (string) $pass);
    echo "Password set for $name.\n";
}
