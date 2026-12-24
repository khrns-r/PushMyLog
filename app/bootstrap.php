<?php
// Shared by the web front controller and the command-line tools.
require __DIR__ . '/../vendor/autoload.php';

error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', PHP_SAPI === 'cli' ? '1' : '0');
ini_set('log_errors', '1');
date_default_timezone_set('UTC');

$file = getenv('PML_CONFIG') ?: __DIR__ . '/../config.php';
if (!is_file($file)) {
    http_response_code(503);
    exit("Copy config.sample.php to config.php and fill it in.\n");
}
return PushMyLog\Config::normalize(require $file);
