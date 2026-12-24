<?php
namespace PushMyLog\Ingest;

use PushMyLog\Level;

/** Maps any shipper's record to one common shape. Unknown fields are kept in attrs. */
final class Normalizer
{
    private const MESSAGE_BYTES = 32768;
    private const ATTRS_BYTES = 65535;
    private const LEVELS = 20;
    private const JSON = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR;

    /** Field names to look for, first match wins. Dots reach into nested objects. */
    private const MAP = [
        'ts' => ['ts', 'timestamp', '@timestamp', 'time', 'datetime', 'date', '_SOURCE_REALTIME_TIMESTAMP', '__REALTIME_TIMESTAMP'],
        'level' => ['level', 'severity', 'lvl', 'loglevel', 'log_level', 'level_name', 'PRIORITY', 'priority', 'pri'],
        'message' => ['message', 'msg', 'log', 'MESSAGE', 'text', 'event.original'],
        'host' => ['host', 'hostname', '_HOSTNAME', 'host.name', 'node'],
        'app' => ['app', 'service', 'application', 'program', 'ident', 'appname', 'SYSLOG_IDENTIFIER', '_SYSTEMD_UNIT',
                  'service.name', 'container_name', 'kubernetes.container_name', 'channel', 'tag'],
    ];

    private array $mask;
    private array $seen = [];
    private LineParser $lines;

    /** @param string $type one of SourceType */
    public function __construct(private readonly string $type, private readonly array $config, private readonly array $defaults, private readonly int $nowMs)
    {
        $names = array_map('strtolower', $config['mask']);
        $this->mask = array_flip($names);
        // nginx error, Apache error and classic syslog times have no zone, so it has to be told.
        $this->lines = new LineParser(self::zone($defaults['tz'] ?? '') ?? self::zone($config['log_timezone'] ?? '') ?? new \DateTimeZone($config['timezone']), $nowMs, $names);
    }

    public function log(array $r): array
    {
        $id = $this->eventId($r);
        unset($r['event_id']);
        if ($this->type === 'docker') {
            $r = ContainerParser::unwrap($r);
        }
        $rawTs = $this->take($r, 'ts');
        $level = Level::parse($this->take($r, 'level', fn($v) => Level::parse($v) !== null));
        $message = $this->take($r, 'message', fn($v) => $v !== '' && $v !== []);

        // Raw nginx, Apache and syslog lines, or access logs already split by the shipper.
        $line = is_string($message) ? $this->lines->parse($message, $this->type) : null;
        if ($message === null && $this->type !== 'other' && ($line = $this->lines->fromFields($r))) {
            $r = [];
            if (!isset($line['attrs']['client_ip']) && filter_var($line['attrs']['host'] ?? '', FILTER_VALIDATE_IP)) {
                $line['attrs']['client_ip'] = $line['attrs']['host']; // the stock "apache" parsers call it host
                unset($line['attrs']['host']);
            }
            $r = $line['attrs'];
            $line['attrs'] = [];
        }
        if (!$line && isset($r['facility'], $r['procid'])) { // Vector's own syslog source
            $r['pid'] = $r['procid'];
            unset($r['procid']);
        }
        if ($this->type === 'docker' && $rawTs !== null) {
            unset($line['ts']); // the container engine states a time zone, an nginx error line inside does not
        }
        [$ts, $trusted] = $this->time($line['ts'] ?? $rawTs);
        if (!$trusted && isset($line['ts'])) {
            [$ts, $trusted] = $this->time($rawTs);
        }
        if (!$trusted && $rawTs !== null) {
            $r['ts_original'] = $rawTs;
        }
        $host = ($line['host'] ?? '') ?: $this->scalar($this->take($r, 'host')) ?: $this->defaults['host'];
        $app = $this->scalar($this->take($r, 'app')) ?: ($line['app'] ?? '') ?: $this->defaults['app'] ?: $this->appFromFile($r['file'] ?? null) ?: (in_array($this->type, ['nginx', 'apache'], true) ? $this->type : '');
        if ($line) {
            $message = $line['message'];
            $level ??= $line['level'];
            $r += $line['attrs'];
        }
        if ($this->type === 'docker') {
            $r += ['format' => 'container']; // unless the line inside had a format of its own
        }
        $r = self::shallow($this->redact($r));

        $text = is_string($message) ? $message : ($message === null ? '' : json_encode($this->redact((array) $message), self::JSON));
        $text = rtrim(mb_scrub($text, 'UTF-8'), "\r\n");
        $level ??= Level::guess($text);
        if ($text === '') {
            $text = $r ? json_encode($r, self::JSON) : '(empty)'; // so text search still finds it
        }
        $attrs = $r ? json_encode($r, self::JSON) : null;
        if ($attrs !== null && strlen($attrs) > self::ATTRS_BYTES) {
            $attrs = json_encode(['_truncated' => true, '_start' => mb_strcut($attrs, 0, 8192)], self::JSON);
        }

        return [
            'ts' => $ts, 'event_id' => $id, 'received_at' => $this->nowMs, 'level' => $level,
            'host' => $this->short($host), 'app' => $this->short($app),
            'message' => mb_strcut($text, 0, self::MESSAGE_BYTES), 'attrs' => $attrs,
        ];
    }

    /** Every numeric field becomes one sample. $only limits which names are kept. */
    public function samples(array $r, array $only): array
    {
        [$ts] = $this->time($this->take($r, 'ts'));
        $host = $this->short($this->scalar($this->take($r, 'host')) ?: $this->defaults['host']);
        $prefix = $this->defaults['app'] !== '' ? $this->defaults['app'] . '.' : '';
        if (isset($r['name'], $r['value']) && is_numeric($r['value'])) {
            $r = [(string) $r['name'] => $r['value']];
        }
        $out = [];
        foreach ($r as $k => $v) {
            if (is_numeric($v) && is_finite((float) $v) && (!$only || in_array((string) $k, $only, true))) {
                $out[] = ['ts' => intdiv($ts, 1000), 'host' => $host, 'name' => $this->short($prefix . $k), 'value' => (float) $v];
            }
        }
        return $out;
    }

    /**
     * Same record, same id, so a retried batch is not stored twice.
     * Identical lines within one batch are numbered, so real repeats are kept.
     */
    private function eventId(array $r): string
    {
        if (is_scalar($r['event_id'] ?? null) && $r['event_id'] !== '') {
            return md5((string) $r['event_id'], true);
        }
        $h = md5(json_encode($r, self::JSON) . json_encode($this->defaults));
        $n = $this->seen[$h] = ($this->seen[$h] ?? 0) + 1;
        return md5("$h#$n", true);
    }

    /** @return array{int,bool} milliseconds, and whether the event's own time was used */
    private function time(mixed $v): array
    {
        $ms = null;
        if (is_numeric($v)) {
            $n = (float) $v;
            $ms = match (true) {
                $n > 1e17 => $n / 1e6,   // nanoseconds
                $n > 1e14 => $n / 1e3,   // microseconds
                $n > 1e11 => $n,         // milliseconds
                default => $n * 1000,
            };
        } elseif (is_string($v) && $v !== '' && strlen($v) < 64) {
            $s = preg_replace('/(\.\d{6})\d+/', '$1', $v); // PHP stops at microseconds
            $d = \DateTimeImmutable::createFromFormat('d/M/Y:H:i:s O', $s) ?: null; // nginx, Apache
            try {
                $d ??= new \DateTimeImmutable($s, new \DateTimeZone('UTC'));
                $ms = (float) $d->format('Uv');
            } catch (\Exception) {
            }
        }
        $oldest = $this->nowMs - $this->config['retention_days'] * 86400000;
        return $ms !== null && $ms >= $oldest && $ms <= $this->nowMs + 86400000
            ? [(int) $ms, true]
            : [$this->nowMs, false];
    }

    /** Removes and returns the first mapped field that exists (and passes $ok). */
    private function take(array &$r, string $field, ?callable $ok = null): mixed
    {
        foreach (self::MAP[$field] as $name) {
            $path = array_key_exists($name, $r) ? [$name] : explode('.', $name);
            $ref = &$r;
            foreach (array_slice($path, 0, -1) as $p) {
                if (!is_array($ref[$p] ?? null)) {
                    unset($ref);
                    continue 2;
                }
                $ref = &$ref[$p];
            }
            $last = end($path);
            if (!isset($ref[$last]) || ($ok ? !$ok($ref[$last]) : is_array($ref[$last]))) {
                unset($ref);
                continue;
            }
            $v = $ref[$last];
            unset($ref[$last], $ref);
            return $v;
        }
        return null;
    }

    private function redact(array $r): array
    {
        foreach ($r as $k => $v) {
            if (isset($this->mask[strtolower((string) $k)])) {
                $r[$k] = '***';
            } elseif (is_array($v)) {
                $r[$k] = $this->redact($v);
            }
        }
        return $r;
    }

    /** MariaDB refuses JSON deeper than 31 levels, which would block the whole batch. Deeper parts are kept as text. */
    private static function shallow(array $r, int $levels = self::LEVELS): array
    {
        foreach ($r as $k => $v) {
            if (is_array($v)) {
                $r[$k] = $levels > 1 ? self::shallow($v, $levels - 1) : json_encode($v, self::JSON);
            }
        }
        return $r;
    }

    /** /var/log/nginx/access.log is nginx, /var/log/backup.log is backup */
    private function appFromFile(mixed $file): string
    {
        if (!is_string($file) || $file === '') {
            return '';
        }
        return preg_match('~/(nginx|apache2|httpd)/~', $file, $m)
            ? ($m[1] === 'nginx' ? 'nginx' : 'apache')
            : preg_replace('/\.(log|txt|out)$/', '', basename($file));
    }

    private static function zone(string $name): ?\DateTimeZone
    {
        try {
            return $name === '' ? null : new \DateTimeZone($name);
        } catch (\Exception) {
            return null;
        }
    }

    private function scalar(mixed $v): string
    {
        return is_scalar($v) ? trim((string) $v) : '';
    }

    private function short(string $s): string
    {
        return mb_substr(mb_scrub($s, 'UTF-8'), 0, 64);
    }
}
