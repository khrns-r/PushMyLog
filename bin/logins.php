<?php
// Moves the admin logins, with password, linked app and recovery codes, to a new database:
//   php bin/logins.php export FILE     before
//   php bin/logins.php import FILE     after. Creates the tables if needed, and replaces logins with the same name.
// Both need the same setup_key in config.php, because the file is encrypted with it.
if (PHP_SAPI !== 'cli') exit;
$config = require __DIR__ . '/../app/bootstrap.php';
[, $action, $file] = $argv + [1 => '', 2 => ''];
if (!in_array($action, ['export', 'import'], true) || $file === '') {
    exit("Usage: php bin/logins.php export|import FILE\n");
}
$db = new PushMyLog\Store\Db($config['db']);
$backup = new PushMyLog\Store\LoginBackup($db, (string) ($config['setup_key'] ?? ''));
try {
    if ($action === 'export') {
        $text = $backup->export();
        umask(0077);
        if (file_put_contents($file, $text) === false) {
            exit(1);
        }
        echo "Saved to $file.\n";
    } else {
        $text = file_get_contents($file);
        if ($text === false) {
            exit(1);
        }
        (new PushMyLog\Store\Schema($db, $config))->install();
        echo 'Restored: ', implode(', ', $backup->import($text)), "\n";
    }
} catch (PushMyLog\HttpError $e) {
    fwrite(STDERR, $e->getMessage() . "\n");
    exit(1);
}
