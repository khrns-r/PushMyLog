<?php
// Copy to config.php and edit. Keep this file outside the public folder.
return [
    // Public address, no trailing slash. https:// turns on secure cookies.
    'url' => 'https://logs.example.com',

    'db' => [
        'dsn'  => 'mysql:host=localhost;dbname=CPANELUSER_logs;charset=utf8mb4',
        'user' => 'CPANELUSER_logs',
        'pass' => 'CHANGE_ME',
    ],

    // Needed once, at /setup. Use a long random string.
    'setup_key' => 'CHANGE_ME',

    'timezone' => 'Asia/Jakarta',   // display only; storage is always UTC

    // Time zone of servers whose log lines do not state one: nginx error, Apache error and
    // classic syslog. '' means the same as above. Override per shipper with ?tz=UTC in the URL.
    'log_timezone' => '',

    'retention_days' => 14,         // raw logs, all clients
    'rollup_days'    => 365,        // per-minute counts for the volume chart
    'metrics_days'   => 30,         // CPU, memory and other samples

    'limits' => [
        'body_bytes'     => 2 * 1024 * 1024,    // as received
        'inflated_bytes' => 16 * 1024 * 1024,   // after gzip
        'events'         => 5000,               // per request
        'query_seconds'  => 8,                  // per search
    ],

    // Values under these keys are masked before storage, at any depth.
    'mask' => ['password', 'passwd', 'pwd', 'secret', 'token', 'access_token', 'refresh_token',
               'authorization', 'cookie', 'set-cookie', 'api_key', 'apikey', 'x-api-key', 'pin', 'otp'],
];
