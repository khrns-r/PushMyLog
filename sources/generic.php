<?php
// Field names to look for, first match wins. Dots reach into nested objects.
// Source-specific files are tried first, then this one.
return [
    'ts'      => ['ts', 'timestamp', '@timestamp', 'time', 'datetime', 'date', '_SOURCE_REALTIME_TIMESTAMP', '__REALTIME_TIMESTAMP'],
    'level'   => ['level', 'severity', 'lvl', 'loglevel', 'log_level', 'level_name', 'PRIORITY', 'priority', 'pri'],
    'message' => ['message', 'msg', 'log', 'MESSAGE', 'text', 'event.original'],
    'host'    => ['host', 'hostname', '_HOSTNAME', 'host.name', 'node'],
    'app'     => ['app', 'service', 'application', 'program', 'ident', 'appname', 'SYSLOG_IDENTIFIER', '_SYSTEMD_UNIT',
                  'service.name', 'container_name', 'kubernetes.container_name', 'channel'],
];
