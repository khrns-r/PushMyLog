<?php
declare(strict_types=1);

namespace PushMyLog;

use PDO;
use RuntimeException;
use Throwable;

/**
 * Small in-app "fail2ban", made from guard.php v2. Settings are under 'guard' in config.php.
 *
 * It scores visitors for scanner paths, attack strings, request floods and failed logins, and bans at ban_score.
 * With enforce off it only logs. Events go to storage/guard/guard.log and to the built-in "pushmylog guard" source.
 * Ingest requests do not pass through it.
 * CrowdSec sync is optional and off: set 'crowdsec' => true and run "php bin/guard.php sync" from cron every minute.
 */
final class Guard
{
    // Do not edit here: set these under 'guard' in config.php so updates keep your settings.
    private const DEFAULTS = [
        'enabled'       => true,
        'enforce'       => false,            // false = log only. Set true after checking the log.
        'data_dir'      => '',               // set by Config; must not be reachable from the web
        'skip_params'   => [],               // query fields that may hold attack text, such as a log search
        'allow_ips'     => [],               // your own IPs or CIDRs, never blocked
        'behind_cf'     => false,            // true only if the site is proxied by Cloudflare
        'ban_score'     => 100,              // points that trigger a ban
        'score_window'  => 600,              // seconds in which points add up
        'ban_seconds'   => 3600,             // first ban; doubles on each repeat, max 7 days
        'rate_limit'    => 120,              // PHP requests per IP per minute, 0 = off
        'crowdsec'      => false,            // true = sync with your CrowdSec server
        'cs_url'        => '',               // e.g. https://crowdsec.example.com
        'cs_key'        => '',               // cscli bouncers add ...  (pull: CrowdSec -> site)
        'cs_machine'    => '',               // cscli machines add ...  (push: site -> CrowdSec)
        'cs_password'   => '',
    ];

    // Paths no real visitor asks for. Remove any that your site really uses.
    private const TRAPS = '~(?:^|/)(?:\.env|\.git/|\.aws/|wp-login\.php|xmlrpc\.php|wp-config|phpunit/|vendor/phpunit|eval-stdin\.php|(?:alfa|c99|r57|wso|shell)\.php)~i';

    // Deliberately few and specific, to keep false positives low.
    private const RULES = [
        'sqli'      => ['~\bunion\b[\s/*!()]+(?:all[\s/*!()]+)?select\b|\b(?:sleep|benchmark|extractvalue|updatexml)\s*\(|\binformation_schema\b|[\'"]\s*(?:or|and)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d~i', 50],
        'traversal' => ['~(?:\.\.[/\\\\]){2,}|/etc/passwd|/proc/self/~i', 50],
        'wrapper'   => ['~(?:php|phar|expect|zip|data)://|data:text/html~i', 50],
        'xss'       => ['~<script\b|\bon(?:error|load|mouseover)\s*=|javascript:~i', 30],
        'rce'       => ['~(?:;|\||`|\$\()\s*(?:cat|wget|curl|bash|sh|nc|id|whoami)\b|\b(?:base64_decode|shell_exec|passthru)\s*\(|\$\{jndi:~i', 50],
    ];

    // From cloudflare.com/ips - check now and then for changes.
    private const CF = [
        '173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22','141.101.64.0/18',
        '108.162.192.0/18','190.93.240.0/20','188.114.96.0/20','197.234.240.0/22','198.41.128.0/17',
        '162.158.0.0/15','104.16.0.0/13','104.24.0.0/14','172.64.0.0/13','131.0.72.0/22',
        '2400:cb00::/32','2606:4700::/32','2803:f800::/32','2405:b500::/32','2405:8100::/32',
        '2a06:98c0::/29','2c0f:f248::/32',
    ];

    private static array $c = self::DEFAULTS;
    private static ?PDO $db = null;
    private static string $ip = '';
    private static string $key = '';
    private static bool $allowed = false;
    private static ?\Closure $sink = null;

    /** @param ?\Closure $sink also receives each logged event, as an array. It must not throw. */
    public static function run(array $config, ?\Closure $sink = null): void
    {
        self::$sink = $sink;
        self::$c = array_merge(self::DEFAULTS, $config);
        if (!self::$c['enabled']) return;
        try {
            self::$ip = self::clientIp();
            self::$key = self::ipKey(self::$ip);
            self::$allowed = self::inRanges(self::$ip, self::$c['allow_ips']);
            if (self::$allowed) return;

            $until = self::bannedUntil();
            if ($until > time()) { self::deny(403, $until - time()); return; }
            if ($cs = self::crowdsecDecision()) {
                if (!self::$c['enforce']) self::log('crowdsec', 0, 0, (string)$cs['scenario']);
                self::deny(403, $cs['until'] - time());
                return;
            }
            self::rateLimit();
            self::inspect();
        } catch (Throwable $e) {
            // Fail open: a guard problem must not take the site down.
            error_log('guard: ' . $e->getMessage());
        }
    }

    /** Add points to the current visitor. Bans when the total reaches ban_score. */
    public static function event(string $type, int $points = 10, string $detail = ''): void
    {
        if (self::$key === '' || self::$allowed) return;
        try {
            $db = self::db();
            $now = time();
            $db->prepare('INSERT INTO events(k,t,p) VALUES(?,?,?)')->execute([self::$key, $now, $points]);
            $q = $db->prepare('SELECT COALESCE(SUM(p),0) FROM events WHERE k=? AND t>?');
            $q->execute([self::$key, $now - self::$c['score_window']]);
            $score = (int)$q->fetchColumn();
            self::log($type, $points, $score, $detail);
            if ($score >= self::$c['ban_score']) self::ban($type);
        } catch (Throwable $e) {
            error_log('guard: ' . $e->getMessage());
        }
    }

    /** Clear points for the current visitor, e.g. after a successful login. */
    public static function reset(): void
    {
        if (self::$key === '') return;
        try {
            self::db()->prepare('DELETE FROM events WHERE k=?')->execute([self::$key]);
        } catch (Throwable $e) {
            error_log('guard: ' . $e->getMessage());
        }
    }

    public static function ip(): string { return self::$ip; }

    /**
     * Like event(), but not for requests that another website made the browser send. Otherwise a page
     * with <img src=".../wp-login.php"> could get its visitors banned here. The request itself is still refused.
     */
    private static function score(string $type, int $points, string $detail): void
    {
        if (($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '') === 'cross-site') self::log("{$type}_cross_site", 0, 0, $detail);
        else self::event($type, $points, $detail);
    }

    private static function inspect(): void
    {
        $uri = (string)($_SERVER['REQUEST_URI'] ?? '');
        $path = rawurldecode((string)strtok($uri, '?'));
        if (preg_match(self::TRAPS, $path)) {
            self::score('trap', self::$c['ban_score'], $path);
            self::stopIfBanned();
            return;
        }
        // POST bodies are skipped on purpose: articles, code and passwords cause false positives.
        $parts = [$path, (string)($_SERVER['HTTP_USER_AGENT'] ?? '')];
        $input = [array_diff_key($_GET, array_flip(self::$c['skip_params'])), $_COOKIE];
        array_walk_recursive($input, static function ($v, $k) use (&$parts) {
            $parts[] = (string)$k;
            $parts[] = (string)$v;
        });
        $text = substr(implode("\n", $parts), 0, 16384);
        $text .= "\n" . rawurldecode($text); // catches double encoding
        foreach (self::RULES as $name => [$regex, $points]) {
            if (preg_match($regex, $text, $m)) {
                self::score($name, $points, $m[0]);
                self::deny(403, 0);
                return;
            }
        }
    }

    private static function rateLimit(): void
    {
        $max = self::$c['rate_limit'];
        if ($max <= 0) return;
        $db = self::db();
        $slot = intdiv(time(), 60);
        $db->prepare('INSERT INTO hits(k,s,n) VALUES(?,?,1) ON CONFLICT(k,s) DO UPDATE SET n=n+1')->execute([self::$key, $slot]);
        $q = $db->prepare('SELECT n FROM hits WHERE k=? AND s=?');
        $q->execute([self::$key, $slot]);
        $n = (int)$q->fetchColumn();
        if ($n === $max + 1) self::score('rate', 25, (string)$n);
        if ($n > $max) self::deny(429, 60 - time() % 60);
        if (random_int(1, 500) === 1) self::cleanup();
    }

    private static function bannedUntil(): int
    {
        $q = self::db()->prepare('SELECT until FROM bans WHERE k=? AND sim=?');
        $q->execute([self::$key, self::sim()]);
        return (int)$q->fetchColumn();
    }

    /** Bans made in log-only mode are marked simulated, so they never block or reach CrowdSec. */
    private static function sim(): int { return self::$c['enforce'] ? 0 : 1; }

    private static function ban(string $reason): void
    {
        if (self::inRanges(self::$ip, self::CF)) {
            self::log('BAN_SKIPPED', 0, 0, 'Cloudflare IP: set behind_cf to true');
            return;
        }
        $db = self::db();
        $q = $db->prepare('SELECT times FROM bans WHERE k=? AND sim=?');
        $q->execute([self::$key, self::sim()]);
        $times = (int)$q->fetchColumn() + 1;
        $secs = min(self::$c['ban_seconds'] * 2 ** min($times - 1, 10), 604800);
        $db->prepare('REPLACE INTO bans(k,until,times,reason,sim,pushed) VALUES(?,?,?,?,?,0)')
           ->execute([self::$key, time() + $secs, $times, $reason, self::sim()]);
        $db->prepare('DELETE FROM events WHERE k=?')->execute([self::$key]);
        self::log('BAN', 0, 0, "$reason {$secs}s");
    }

    private static function stopIfBanned(): void
    {
        $until = self::bannedUntil();
        if ($until > time()) self::deny(403, $until - time());
    }

    private static function deny(int $code, int $retry): void
    {
        if (!self::$c['enforce']) return;
        http_response_code($code);
        header('Cache-Control: no-store');
        if ($retry > 0) header('Retry-After: ' . $retry);
        exit($code === 429 ? 'Too many requests' : 'Forbidden');
    }

    private static function clientIp(): string
    {
        $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
        $cf = (string)($_SERVER['HTTP_CF_CONNECTING_IP'] ?? '');
        // Trust the header only when the connection really comes from Cloudflare.
        if (self::$c['behind_cf'] && filter_var($cf, FILTER_VALIDATE_IP) && self::inRanges($ip, self::CF)) return $cf;
        return $ip;
    }

    /** IPv6 visitors own a whole /64, so count them by prefix. */
    private static function ipKey(string $ip): string
    {
        $bin = inet_pton($ip);
        if ($bin === false) throw new RuntimeException('bad client IP');
        return strlen($bin) === 16 ? inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64' : $ip;
    }

    private static function inRanges(string $ip, array $ranges): bool
    {
        $a = @inet_pton($ip);
        if ($a === false) return false;
        foreach ($ranges as $range) {
            [$net, $bits] = array_pad(explode('/', $range, 2), 2, null);
            $b = @inet_pton($net);
            if ($b === false || strlen($a) !== strlen($b)) continue;
            $bits = $bits === null ? strlen($a) * 8 : (int)$bits;
            $full = intdiv($bits, 8);
            $rest = $bits % 8;
            if (substr($a, 0, $full) !== substr($b, 0, $full)) continue;
            if ($rest === 0) return true;
            $mask = 0xFF << (8 - $rest) & 0xFF;
            if ((ord($a[$full]) & $mask) === (ord($b[$full]) & $mask)) return true;
        }
        return false;
    }

    private static function db(): PDO
    {
        if (self::$db) return self::$db;
        $dir = self::$c['data_dir'];
        if (!is_dir($dir)) @mkdir($dir, 0700, true);
        $db = new PDO('sqlite:' . $dir . '/guard2.sqlite', null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_TIMEOUT => 1,
        ]);
        $db->exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;');
        $db->exec('CREATE TABLE IF NOT EXISTS events(k TEXT, t INT, p INT);
            CREATE INDEX IF NOT EXISTS events_k ON events(k,t);
            CREATE TABLE IF NOT EXISTS hits(k TEXT, s INT, n INT, PRIMARY KEY(k,s));
            CREATE TABLE IF NOT EXISTS bans(k TEXT PRIMARY KEY, until INT, times INT, reason TEXT, sim INT, pushed INT);
            CREATE TABLE IF NOT EXISTS cs(id INTEGER PRIMARY KEY, s TEXT, e TEXT, until INT, scenario TEXT, origin TEXT);
            CREATE INDEX IF NOT EXISTS cs_s ON cs(s);
            CREATE INDEX IF NOT EXISTS cs_range ON cs(s,e) WHERE s<>e;
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);');
        return self::$db = $db;
    }

    // ---------------------------------------------------------------- CrowdSec

    /** Looks only at the local copy, so page loads never wait for the CrowdSec server. */
    private static function crowdsecDecision(): ?array
    {
        if (!self::$c['crowdsec'] || !($r = self::range(self::$ip))) return null;
        $q = self::db()->prepare('SELECT until,scenario FROM cs WHERE s=:i AND e=:i AND until>:t
            UNION ALL SELECT until,scenario FROM cs WHERE s<>e AND s<=:i AND e>=:i AND until>:t LIMIT 1');
        $q->execute(['i' => $r[0], 't' => time()]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** IP or CIDR to [first, last] address as sortable hex. IPv4 is mapped into IPv6. */
    private static function range(string $value): ?array
    {
        [$net, $bits] = array_pad(explode('/', $value, 2), 2, null);
        $b = @inet_pton($net);
        if ($b === false) return null;
        $v4 = strlen($b) === 4;
        $bits = $bits === null ? 128 : (int)$bits + ($v4 ? 96 : 0);
        if ($bits < 0 || $bits > 128) return null;
        if ($v4) $b = str_repeat("\0", 10) . "\xff\xff" . $b;
        $mask = str_repeat("\xff", intdiv($bits, 8));
        if ($bits % 8) $mask .= chr(0xFF << (8 - $bits % 8) & 0xFF);
        $mask = str_pad($mask, 16, "\0");
        return [bin2hex($b & $mask), bin2hex($b | ~$mask)];
    }

    /** True if any allow-listed address is inside this IP or range. An IPv6 ban covers a whole /64. */
    private static function overlapsAllowed(string $value): bool
    {
        $r = self::range($value);
        foreach (self::$c['allow_ips'] as $allow) {
            $a = self::range($allow);
            if ($r && $a && $a[0] <= $r[1] && $a[1] >= $r[0]) return true;
        }
        return false;
    }

    /** Used by bin/guard.php */
    public static function cli(array $config, string $cmd): int
    {
        self::$c = array_merge(self::DEFAULTS, $config);
        ini_set('memory_limit', '512M');
        try {
            if ($cmd === 'sync') return self::sync();
            if ($cmd === 'status') return self::status();
            echo "Usage: php bin/guard.php sync|status\n";
            return 2;
        } catch (Throwable $e) {
            try { self::meta('last_error', date('c') . ' ' . $e->getMessage()); } catch (Throwable) {}
            fwrite(STDERR, 'guard: ' . $e->getMessage() . "\n");
            return 1;
        }
    }

    /** One line for the Sources page. */
    public static function summary(): string
    {
        if (!self::$c['enabled']) return 'off';
        if (!extension_loaded('pdo_sqlite')) return 'not running, the pdo_sqlite extension is missing';
        try {
            $q = self::db()->prepare('SELECT COUNT(*) FROM bans WHERE sim=? AND until>?');
            $q->execute([self::sim(), time()]);
            $n = (int)$q->fetchColumn();
            $sync = !self::$c['crowdsec'] ? 'off' : (self::meta('last_error') !== '' ? 'on, last sync failed' : 'on');
            return (self::$c['enforce'] ? "blocking, $n banned now" : "log only, $n would be banned now") . ", CrowdSec $sync";
        } catch (Throwable $e) {
            return 'not running, ' . $e->getMessage();
        }
    }

    private static function status(): int
    {
        $db = self::db();
        $n = static fn(string $sql): int => (int)$db->query($sql)->fetchColumn();
        $now = time();
        $last = (int)self::meta('last_sync');
        echo 'mode:                ', self::$c['enforce'] ? 'enforce' : 'log only', "\n",
             'bans made here:      ', $n("SELECT COUNT(*) FROM bans WHERE sim=0 AND until>$now"),
             ' (', $n("SELECT COUNT(*) FROM bans WHERE sim=0 AND pushed=0 AND until>$now"), " waiting to be sent)\n",
             'CrowdSec:            ', self::$c['crowdsec'] ? 'on' : 'off', "\n",
             'from CrowdSec:       ', $n("SELECT COUNT(*) FROM cs WHERE until>$now"), "\n",
             'last good sync:      ', $last ? ($now - $last) . 's ago' : 'never', "\n",
             'last error:          ', self::meta('last_error') ?: 'none', "\n";
        return 0;
    }

    private static function sync(): int
    {
        if (!self::$c['crowdsec']) {
            echo "CrowdSec sync is off. Set 'crowdsec' => true under 'guard' in config.php.\n";
            return 0;
        }
        if (self::$c['cs_url'] === '') throw new RuntimeException('cs_url is empty');
        $host = (string)parse_url(self::$c['cs_url'], PHP_URL_HOST);
        if (!str_starts_with(self::$c['cs_url'], 'https://') && !in_array($host, ['127.0.0.1', 'localhost'], true)) {
            throw new RuntimeException('cs_url must be https://');
        }
        self::db();
        $lock = fopen(self::$c['data_dir'] . '/sync.lock', 'c');
        if (!flock($lock, LOCK_EX | LOCK_NB)) return 0; // previous run is still busy

        $errors = [];
        // Pull first: a removal from CrowdSec must not hit a ban that is only sent below.
        foreach (['pull' => 'cs_key', 'push' => 'cs_machine'] as $step => $needs) {
            if (self::$c[$needs] === '') continue;
            try { self::$step(); } catch (Throwable $e) { $errors[] = "$step: " . $e->getMessage(); }
        }
        self::cleanup();
        if ($errors) throw new RuntimeException(implode('; ', $errors));
        self::meta('last_sync', (string)time());
        self::meta('last_error', '');
        return 0;
    }

    /** CrowdSec -> site. Changes only, plus a full reload daily and after any failed run. */
    private static function pull(): void
    {
        $full = self::meta('synced') !== '1' || time() - (int)self::meta('last_full') > 86400;
        self::meta('synced', '0'); // CrowdSec counts changes as delivered once it has answered
        $res = self::api('GET', '/v1/decisions/stream?dedup=false&scopes=ip,range&startup=' . ($full ? 'true' : 'false'),
            null, ['X-Api-Key: ' . self::$c['cs_key']]);
        $now = time();
        $db = self::db();
        $db->beginTransaction();
        try {
            if ($full) $db->exec('DELETE FROM cs');
            $del = $db->prepare('DELETE FROM cs WHERE id=?');
            $lift = [];
            foreach ($res['deleted'] ?? [] as $d) {
                $del->execute([$d['id']]);
                if (($d['origin'] ?? '') === 'guard' && ($r = self::range((string)$d['value']))) $lift[implode($r)] = true;
            }
            $add = $db->prepare('REPLACE INTO cs(id,s,e,until,scenario,origin) VALUES(?,?,?,?,?,?)');
            foreach ($res['new'] ?? [] as $d) {
                $secs = self::seconds((string)$d['duration']);
                if (strtolower((string)$d['type']) !== 'ban' || $secs <= 0 || !($r = self::range((string)$d['value']))) continue;
                $add->execute([$d['id'], $r[0], $r[1], $now + $secs, $d['scenario'] ?? '', $d['origin'] ?? '']);
            }
            // "cscli decisions delete" also lifts the matching ban made here.
            $still = $db->prepare("SELECT 1 FROM cs WHERE s=? AND e=? AND origin='guard' AND until>?");
            $unban = $db->prepare('DELETE FROM bans WHERE k=?');
            foreach ($db->query('SELECT k FROM bans WHERE pushed=1 AND until>' . $now)->fetchAll(PDO::FETCH_COLUMN) as $k) {
                $r = self::range($k);
                if (!$full && !isset($lift[implode($r)])) continue;
                $still->execute([$r[0], $r[1], $now]);
                if (!$still->fetchColumn()) $unban->execute([$k]);
            }
            if ($full) self::meta('last_full', (string)$now);
            self::meta('synced', '1');
            $db->commit();
        } catch (Throwable $e) {
            $db->rollBack();
            throw $e;
        }
    }

    /** Site -> CrowdSec. Sends bans made here; whatever fails is retried on the next run. */
    private static function push(): void
    {
        $now = time();
        $rows = self::db()->query("SELECT k,until,reason FROM bans WHERE sim=0 AND pushed=0 AND until>$now LIMIT 200")->fetchAll(PDO::FETCH_ASSOC);
        // Matching on "until" leaves a ban alone if it was renewed while we were sending.
        $done = self::db()->prepare('UPDATE bans SET pushed=? WHERE k=? AND until=?');
        $alerts = [];
        $keys = [];
        foreach ($rows as $b) {
            [$net] = explode('/', $b['k']);
            // Never send private, reserved or allow-listed addresses.
            if (!filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
                || self::overlapsAllowed($b['k'])) {
                $done->execute([2, $b['k'], $b['until']]); // 2 = stays local
                continue;
            }
            $keys[] = [1, $b['k'], $b['until']];
            $scope = str_contains($b['k'], '/') ? 'Range' : 'Ip';
            $scenario = 'guard/' . $b['reason'];
            $at = gmdate('Y-m-d\TH:i:s\Z', $now);
            $alerts[] = [
                'scenario' => $scenario, 'scenario_hash' => '', 'scenario_version' => '2',
                'message' => "$scenario by {$b['k']} on " . self::$c['cs_machine'],
                'events_count' => 1, 'start_at' => $at, 'stop_at' => $at, 'capacity' => 0, 'leakspeed' => '0',
                'simulated' => false, 'remediation' => true, 'events' => [],
                'source' => ['scope' => $scope, 'value' => $b['k']] + ($scope === 'Ip' ? ['ip' => $b['k']] : ['range' => $b['k']]),
                'decisions' => [[
                    'origin' => 'guard', 'type' => 'ban', 'scope' => $scope, 'value' => $b['k'],
                    'duration' => ($b['until'] - $now) . 's', 'scenario' => $scenario,
                ]],
            ];
        }
        if ($alerts) {
            $login = self::api('POST', '/v1/watchers/login', [
                'machine_id' => self::$c['cs_machine'], 'password' => self::$c['cs_password'],
                'scenarios' => array_values(array_unique(array_column($alerts, 'scenario'))),
            ]);
            self::api('POST', '/v1/alerts', $alerts, ['Authorization: Bearer ' . ($login['token'] ?? '')]);
        }
        foreach ($keys as $k) $done->execute($k);
    }

    private static function api(string $method, string $path, ?array $body = null, array $headers = []): array
    {
        if (!function_exists('curl_init')) throw new RuntimeException('PHP curl extension is missing');
        $ch = curl_init(rtrim(self::$c['cs_url'], '/') . $path);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 40, CURLOPT_ENCODING => '',
            CURLOPT_USERAGENT => 'guard-php/2.0',
            CURLOPT_HTTPHEADER => array_merge(['Accept: application/json', 'Content-Type: application/json'], $headers),
        ]);
        if ($body !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body, JSON_THROW_ON_ERROR));
        $out = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($out === false) throw new RuntimeException('cannot reach CrowdSec: ' . curl_error($ch));
        if ($code < 200 || $code > 299) throw new RuntimeException("HTTP $code from " . strtok($path, '?') . ': ' . substr(trim((string)preg_replace('~\s+~', ' ', strip_tags((string)$out))), 0, 150));
        return (array)json_decode((string)$out, true, 32, JSON_THROW_ON_ERROR);
    }

    /** Go duration such as "3h59m12.5s" to seconds. */
    private static function seconds(string $d): int
    {
        if ($d === '' || $d[0] === '-') return 0;
        preg_match_all('~([\d.]+)(ms|h|m|s)~', $d, $m, PREG_SET_ORDER);
        $t = 0.0;
        foreach ($m as [, $n, $u]) $t += (float)$n * ['h' => 3600, 'm' => 60, 's' => 1, 'ms' => 0.001][$u];
        return (int)ceil($t);
    }

    private static function meta(string $k, ?string $v = null): string
    {
        if ($v !== null) {
            self::db()->prepare('REPLACE INTO meta(k,v) VALUES(?,?)')->execute([$k, $v]);
            return $v;
        }
        $q = self::db()->prepare('SELECT v FROM meta WHERE k=?');
        $q->execute([$k]);
        return (string)$q->fetchColumn();
    }

    private static function cleanup(): void
    {
        $now = time();
        self::db()->exec('DELETE FROM events WHERE t<' . ($now - self::$c['score_window'])
            . '; DELETE FROM hits WHERE s<' . (intdiv($now, 60) - 2)
            . '; DELETE FROM cs WHERE until<' . $now
            . '; DELETE FROM bans WHERE until<' . ($now - 2592000));
    }

    private static function log(string $type, int $points, int $score, string $detail): void
    {
        $event = [
            'time' => date('c'), 'ip' => self::$ip, 'type' => $type, 'points' => $points, 'score' => $score,
            'enforce' => self::$c['enforce'], 'detail' => substr($detail, 0, 200),
            'method' => $_SERVER['REQUEST_METHOD'] ?? '',
            'path' => substr((string)strtok((string)($_SERVER['REQUEST_URI'] ?? ''), '?'), 0, 200),
        ];
        if (self::$sink) (self::$sink)($event);
        $line = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $file = self::$c['data_dir'] . '/guard.log';
        if (@filesize($file) > 10485760) @rename($file, $file . '.1');
        file_put_contents($file, $line . "\n", FILE_APPEND | LOCK_EX);
    }
}
