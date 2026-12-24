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

    'retention_days' => 7,          // logs, volume counts and metrics; 7 is also the maximum

    // When the database gets bigger than this, the oldest day of logs is deleted early. 0 = no limit.
    // Stay well below your hosting quota: the files can be about 1.5 times the size counted here.
    'max_db_mb' => 600,

    'limits' => [
        'body_bytes'     => 2 * 1024 * 1024,    // as received
        'inflated_bytes' => 16 * 1024 * 1024,   // after gzip
        'events'         => 5000,               // per request
        'query_seconds'  => 8,                  // per search
    ],

    // Values under these keys are masked before storage, at any depth.
    'mask' => ['password', 'passwd', 'pwd', 'secret', 'token', 'access_token', 'refresh_token',
               'authorization', 'cookie', 'set-cookie', 'api_key', 'apikey', 'x-api-key', 'pin', 'otp'],

    // Blocks scanners and password guessing on the web pages. Ingest is not affected.
    'guard' => [
        'enabled'   => true,
        'enforce'   => false,       // false = only log, see the "pushmylog guard" source. Check it, then set true.
        'allow_ips' => [],          // your own IPs or CIDRs, never blocked, e.g. ['203.0.113.10']
        'behind_cf' => false,       // true if the site is proxied by Cloudflare

        // Optional sync with your own CrowdSec server. Needs a cron job: php bin/guard.php sync
        'crowdsec'    => false,
        'cs_url'      => 'https://crowdsec.example.com',
        'cs_key'      => '',        // cscli bouncers add ...
        'cs_machine'  => '',        // cscli machines add ...
        'cs_password' => '',
    ],
];
