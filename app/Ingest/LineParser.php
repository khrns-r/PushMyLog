<?php
namespace PushMyLog\Ingest;

use PushMyLog\Level;

/**
 * Recognises raw nginx, Apache and syslog lines and pulls out their fields.
 * Patterns are strict and anchored: a line that does not fit is left alone.
 */
final class LineParser
{
    /** Which patterns to try, by source type. "web" is for lines inside syslog. */
    private const FORMATS = [
        'nginx' => ['access', 'nginxError'],
        'apache' => ['access', 'apacheError'],
        'syslog' => ['syslog5424', 'syslog3164'],
        'docker' => ['access', 'nginxError', 'apacheError'],
        'web' => ['access', 'nginxError', 'apacheError'],
        'auto' => ['access', 'nginxError', 'apacheError', 'syslog5424', 'syslog3164'],
    ];
    private const Q = '"((?:[^"\\\\]|\\\\.)*+)"'; // quoted, with escapes
    private const FACILITIES = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'authpriv', 'ftp',
        'ntp', 'audit', 'alert', 'clock', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'];

    /** Names that nginx JSON logs and the usual Vector, Fluent Bit and Fluentd parsers use. */
    private const ACCESS_ALIASES = [
        'client_ip' => ['remote_addr', 'remote', 'client', 'remote_ip', 'clientip'],
        'method' => ['request_method', 'verb'],
        'path' => ['request_uri', 'uri', 'url'],
        'status' => ['code', 'response', 'status_code'],
        'bytes' => ['body_bytes_sent', 'bytes_sent', 'size'],
        'referer' => ['http_referer', 'referrer'],
        'user_agent' => ['http_user_agent', 'agent', 'useragent'],
        'forwarded_for' => ['http_x_forwarded_for'],
    ];

    /** @param string[] $mask lower-case names whose values are hidden in URLs */
    public function __construct(private readonly \DateTimeZone $zone, private readonly int $nowMs, private readonly array $mask)
    {
    }

    /** @return ?array{ts:?int,level:?int,host:string,app:string,message:string,attrs:array} */
    public function parse(string $line, string $type): ?array
    {
        $line = rtrim($line, "\r\n");
        foreach (self::FORMATS[$type] ?? [] as $format) {
            if ($found = $this->$format($line)) {
                return $found;
            }
        }
        return null;
    }

    /** For records that a shipper already split into fields. Null if it is not an access log. */
    public function fromFields(array $r): ?array
    {
        foreach (self::ACCESS_ALIASES as $to => $names) {
            foreach ($names as $n) {
                if (!isset($r[$to]) && is_scalar($r[$n] ?? null)) {
                    $r[$to] = $r[$n];
                    unset($r[$n]);
                }
            }
        }
        if (!isset($r['method']) && is_string($r['request'] ?? null)) {
            $r = $this->request($r['request']) + array_diff_key($r, ['request' => 1]);
        }
        if (!isset($r['status'], $r['method'], $r['path']) || !preg_match('/^[1-5]\d\d$/', (string) $r['status'])) {
            return null;
        }
        $r['status'] = (int) $r['status'];
        $r['path'] = $this->maskUrl((string) $r['path']);
        return $this->accessResult(array_filter($r, fn($v) => $v !== '-' && $v !== ''), null);
    }

    /** nginx and Apache: common, combined, combined with X-Forwarded-For, and vhost_combined */
    private function access(string $s): ?array
    {
        if (!preg_match('/^(?:([\w.\-*]+:\d+) )?([0-9A-Fa-f:.]+|[\w.\-]+) \S+ (\S+) \[(\d\d\/[A-Z][a-z]{2}\/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] '
            . self::Q . ' (\d{3}) (\d+|-)(?: ' . self::Q . ' ' . self::Q . ')?(?: (.*))?$/', $s, $m)) {
            return null;
        }
        $a = ['client_ip' => $m[2], 'user' => $m[3], 'vhost' => $m[1]] + $this->request($m[5]) + [
            'status' => (int) $m[6], 'bytes' => $m[7] === '-' ? 0 : (int) $m[7],
            'referer' => $this->maskUrl($m[8] ?? ''), 'user_agent' => $m[9] ?? '',
        ];
        $rest = $m[10] ?? '';
        if (preg_match('/^' . self::Q . '$/', $rest, $x)) { // the "main" format in nginx.org packages
            $a['forwarded_for'] = $x[1];
        } elseif (preg_match('/^\d+\.\d+$/', $rest)) {
            $a['request_time'] = (float) $rest;
        } else {
            $a['extra'] = $rest;
        }
        return $this->accessResult(array_filter($a, fn($v) => $v !== '' && $v !== '-'), $this->time('d/M/Y:H:i:s O', $m[4]));
    }

    private function accessResult(array $a, ?int $ts): array
    {
        $status = $a['status'];
        return $this->result($ts, $status >= 500 ? 3 : ($status >= 400 ? 4 : 6), '', '',
            isset($a['method']) ? "{$a['method']} {$a['path']} $status" : '"' . ($a['request'] ?? '') . "\" $status", ['format' => 'access'] + $a);
    }

    private function nginxError(string $s): ?array
    {
        if (!preg_match('/^(\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d) \[(\w+)\] (\d+)#\d+: (?:\*(\d+) )?(.*)$/s', $s, $m)) {
            return null;
        }
        $a = ['format' => 'nginx_error', 'pid' => (int) $m[3]] + ($m[4] !== '' ? ['connection' => (int) $m[4]] : []);
        $text = $m[5];
        // Take the last context block: a requested path can contain a fake ", client: 1.2.3.4".
        if (preg_match('/^(.*), client: ([0-9A-Fa-f:.]+|unix:), server: ([^,"]*)((?:, (?:request|subrequest|upstream|host|referrer): ' . self::Q . ')*)$/s', $text, $c)) {
            $text = $c[1];
            $a += ['client_ip' => $c[2]] + ($c[3] !== '' ? ['vhost' => $c[3]] : []);
            preg_match_all('/, (request|subrequest|upstream|host|referrer): ' . self::Q . '/', $c[4], $all, PREG_SET_ORDER);
            foreach ($all as [, $k, $v]) {
                $a += match ($k) {
                    'request' => $this->request($v),
                    'host' => ['http_host' => $v],
                    'referrer' => ['referer' => $this->maskUrl($v)],
                    default => [$k => $this->maskUrl($v)],
                };
            }
        }
        return $this->result($this->time('Y/m/d H:i:s', $m[1]), Level::parse($m[2]), '', 'nginx', $this->maskUrl($text), $a);
    }

    private function apacheError(string $s): ?array
    {
        if (!preg_match('/^\[[A-Z][a-z]{2} ([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)(?:\.(\d{1,6}))? (\d{4})\] \[(?:([\w\-]*):)?([a-z]+)\d?\]'
            . '(?: \[pid (\d+)(?::tid \d+)?\])?((?: \(\d+\)[^\[]*?(?= \[(?:client|remote) ))?)(?: \[(?:client|remote) ([^\]]+)\])? ?(.*)$/s', $s, $m)) {
            return null;
        }
        $ts = $this->time('M j H:i:s Y', preg_replace('/ +/', ' ', "$m[1] $m[3]"));
        $a = ['format' => 'apache_error', 'module' => $m[4], 'pid' => $m[6] === '' ? '' : (int) $m[6],
              'client_ip' => preg_replace('/^(\[?[0-9A-Fa-f:.]*?\]?):\d+$/', '$1', $m[8])];
        $text = $m[9];
        if (preg_match('/^(.*), referer: (\S+)$/s', $text, $x)) {
            $text = $x[1];
            $a['referer'] = $this->maskUrl($x[2]);
        }
        if (preg_match('/^(AH\d{5}): (.*)$/s', $text, $x)) {
            $a['code'] = $x[1];
        }
        return $this->result($ts === null ? null : $ts + (int) round((float) "0.$m[2]" * 1000), Level::parse($m[5]), '', 'apache',
            ltrim(rtrim($m[7]) . ' ') . $this->maskUrl($text), array_filter($a, fn($v) => $v !== ''));
    }

    private function syslog5424(string $s): ?array
    {
        if (!preg_match('/^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[[^\s\]="]+(?: [^\s="\]]+="(?:[^"\\\\\]]|\\\\.)*+")*\])+)(?: (.*))?$/s', $s, $m)
            || $m[1] > 191) {
            return null;
        }
        $a = ['msgid' => $m[6]];
        preg_match_all('/\[([^\s\]="]+)((?: [^\s="\]]+="(?:[^"\\\\\]]|\\\\.)*+")*)\]/', $m[7], $groups, PREG_SET_ORDER);
        foreach ($groups as [, $id, $pairs]) {
            preg_match_all('/ ([^\s="\]]+)="((?:[^"\\\\\]]|\\\\.)*+)"/', $pairs, $kv, PREG_SET_ORDER);
            foreach ($kv as [, $k, $v]) {
                $a[strtok($id, '@')][$k] = preg_replace('/\\\\(["\\\\\]])/', '$1', $v);
            }
        }
        return $this->syslog((int) $m[1], $this->iso($m[2]), $m[3], $m[4], $m[5], preg_replace('/^\xEF\xBB\xBF/', '', $m[8] ?? ''), $a);
    }

    /** The classic format, with or without <PRI>, with the old "Dec 24 07:00:00" or an ISO time. */
    private function syslog3164(string $s): ?array
    {
        if (!preg_match('/^(?:<(\d{1,3})>)?(?:([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)|(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*)) (.*)$/s', $s, $m)) {
            return null;
        }
        $pri = $m[1] === '' ? null : (int) $m[1];
        $tag = '([\w.\/\-()@]+)(?:\[([^\]\s]*)\])?:(?: (.*))?$/s';
        if (preg_match('/^([^\s:\[]+|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+) ' . $tag, $m[4], $t)) {
            [, $host, $app, $pid] = $t;
            $text = $t[4] ?? '';
        } elseif ($pri !== null && preg_match('/^' . $tag, $m[4], $t)) { // some routers leave out the host
            [$host, $app, $pid, $text] = ['', $t[1], $t[2], $t[3] ?? ''];
        } elseif ($pri !== null && preg_match('/^(\S+) (.*)$/s', $m[4], $t)) {
            [$host, $app, $pid, $text] = [$t[1], '', '', $t[2]];
        } else {
            return null; // no PRI and no "name:", so it could be anything
        }
        if ($pri !== null && $pri > 191) {
            return null;
        }
        $ts = $m[2] !== '' ? $this->yearless($m[2]) : $this->iso($m[3]);
        return $this->syslog($pri, $ts, $host, $app, $pid, $text, []);
    }

    private function syslog(?int $pri, ?int $ts, string $host, string $app, string $pid, string $text, array $a): array
    {
        $level = $pri === null ? null : $pri & 7;
        $a = ['format' => 'syslog', 'facility' => $pri === null ? '' : self::FACILITIES[$pri >> 3], 'pid' => ctype_digit($pid) ? (int) $pid : $pid] + $a;
        if ($in = $this->parse($text, 'web')) { // nginx and Apache can log through syslog
            [$ts, $level, $text] = [$in['ts'] ?? $ts, $in['level'] ?? $level, $in['message']];
            $a = $in['attrs'] + $a;
        }
        return $this->result($ts, $level, $host === '-' ? '' : $host, $app === '-' ? '' : $app, $text, array_filter($a, fn($v) => $v !== '' && $v !== '-'));
    }

    private function result(?int $ts, ?int $level, string $host, string $app, string $message, array $attrs): array
    {
        return compact('ts', 'level', 'host', 'app', 'message', 'attrs');
    }

    /** "GET /cart?x=1 HTTP/1.1". Broken requests, often scanners, are kept whole. */
    private function request(string $s): array
    {
        return preg_match('/^([A-Z][A-Z_\-]{1,19}) (.*?)(?: (HTTP\/[\d.]+))?$/s', $s, $m)
            ? ['method' => $m[1], 'path' => $this->maskUrl($m[2])] + (isset($m[3]) ? ['protocol' => $m[3]] : [])
            : ['request' => $this->maskUrl($s)];
    }

    /** Hides ?token=... and similar, using the same names as the "mask" setting. */
    private function maskUrl(string $s): string
    {
        $names = implode('|', array_map(fn($n) => preg_quote($n, '/'), $this->mask));
        return $names === '' ? $s : (preg_replace("/([?&;](?:$names)=)[^&;\\s\"]+/i", '$1***', $s) ?? $s);
    }

    private function time(string $format, string $s): ?int
    {
        $d = \DateTimeImmutable::createFromFormat("!$format", $s, $this->zone);
        return $d ? $d->getTimestamp() * 1000 : null;
    }

    private function iso(string $s): ?int
    {
        try {
            return $s === '-' ? null : (int) (new \DateTimeImmutable(preg_replace('/(\.\d{6})\d+/', '$1', $s), $this->zone))->format('Uv');
        } catch (\Exception) {
            return null;
        }
    }

    /** The year is missing, so use this year, or last year when that would be in the future. */
    private function yearless(string $s): ?int
    {
        $s = preg_replace('/ +/', ' ', $s);
        $year = (int) (new \DateTimeImmutable('@' . intdiv($this->nowMs, 1000)))->setTimezone($this->zone)->format('Y');
        foreach ([$year + 1, $year, $year - 1] as $y) {
            $ts = $this->time('M j H:i:s Y', "$s $y");
            if ($ts !== null && $ts <= $this->nowMs + 86400000) {
                return $ts;
            }
        }
        return null;
    }
}
