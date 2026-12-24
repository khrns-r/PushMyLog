<?php
namespace PushMyLog\Store;

use PushMyLog\SourceType;

/** Creates tables and keeps the daily partitions rolling. Safe to run repeatedly. */
final class Schema
{
    /** Raise this when install() has something new to change in an existing database. */
    private const VERSION = '5';
    private const DAY = 86400;
    private const AHEAD = 3;
    private const CAP_EVERY = 300; // seconds between two looks at the size

    public function __construct(private readonly Db $db, private readonly array $config)
    {
    }

    public function install(): void
    {
        foreach (explode(";\n", file_get_contents(dirname(__DIR__, 2) . '/sql/schema.sql')) as $sql) {
            if (trim($sql) !== '') {
                $this->db->pdo()->exec($sql);
            }
        }
        $this->addColumn('clients', 'type', "VARCHAR(16) NOT NULL DEFAULT 'auto' AFTER name");
        $this->addColumn('users', 'totp_secret', 'VARCHAR(64) NULL');
        $this->addColumn('users', 'totp_step', 'BIGINT UNSIGNED NOT NULL DEFAULT 0');
        if (!$this->partitions()) {
            try {
                $this->db->pdo()->exec('ALTER TABLE logs PARTITION BY RANGE (ts) (PARTITION pmax VALUES LESS THAN MAXVALUE)');
            } catch (\PDOException) {
                // No partition support on this host: rotate() falls back to batched deletes.
            }
        }
        $this->addGuardSource();
        $this->compress();
        $this->rotate();
        $this->db->meta('schema', self::VERSION);
    }

    private function addGuardSource(): void
    {
        if ($this->db->value('SELECT 1 FROM clients WHERE type = ?', [SourceType::GUARD])) {
            return;
        }
        $name = SourceType::GUARD_NAME;
        for ($i = 2; $this->db->value('SELECT 1 FROM clients WHERE name = ?', [$name]); $i++) {
            $name = SourceType::GUARD_NAME . " $i"; // someone already gave this name to a source of their own
        }
        // The limit keeps a flood of attacks from filling the database.
        $this->db->run('INSERT IGNORE INTO clients (name, type, daily_quota) VALUES (?, ?, 20000)', [$name, SourceType::GUARD]);
    }

    /** Logs shrink to about a third. Storing them takes about twice the CPU time. */
    private function compress(): void
    {
        $options = (string) $this->db->value("SELECT CREATE_OPTIONS FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'logs'");
        if (stripos($options, 'compressed') === false) {
            try {
                $this->db->pdo()->exec('ALTER TABLE logs ROW_FORMAT=COMPRESSED KEY_BLOCK_SIZE=4');
            } catch (\PDOException $e) {
                error_log('PushMyLog: this host does not allow compressed tables: ' . $e->getMessage());
            }
        }
    }

    private function addColumn(string $table, string $column, string $type): void
    {
        if (!$this->db->value('SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$table, $column])) {
            $this->db->pdo()->exec("ALTER TABLE $table ADD $column $type");
        }
    }

    /** Brings an older database up to date after new files were uploaded. */
    public function upgradeIfNeeded(): void
    {
        if ($this->db->meta('schema') !== self::VERSION) {
            $this->once('upgrade', 20, fn() => $this->db->meta('schema') === self::VERSION ?: $this->install());
        }
    }

    /** What runs after an answer was sent. No cron job is needed. */
    public function maintain(): void
    {
        $this->upgradeIfNeeded();
        $this->rotateIfDue();
        $this->capIfDue();
    }

    /** Runs rotate() with the first request of each UTC day, so no cron job is needed. */
    public function rotateIfDue(): void
    {
        if (gmdate('Ymd', (int) $this->db->meta('last_rotate')) === gmdate('Ymd')) {
            return;
        }
        $this->db->limitQueries(0);
        try {
            $this->rotate(null, 10, 0);
        } catch (\Throwable $e) {
            $this->db->meta('rotate_error', mb_strcut($e->getMessage(), 0, 250));
            throw $e;
        }
    }

    private function capIfDue(): void
    {
        if ($this->config['max_db_mb'] > 0 ? (int) $this->db->meta('cap_checked') <= time() - self::CAP_EVERY : $this->full()) {
            $this->db->meta('cap_checked', (string) time());
            $this->db->limitQueries(0);
            $this->cap();
        }
    }

    /** Deletes the oldest days until the database fits in max_db_mb. If only today is left, new logs are refused. */
    public function cap(?int $now = null, int $seconds = 10): void
    {
        $this->once('rotate', 0, function () use ($now, $seconds) {
            $today = intdiv($now ?? time(), self::DAY) * self::DAY;
            $max = $this->config['max_db_mb'] * 1048576;
            $until = microtime(true) + $seconds;
            $full = false;
            while ($max > 0 && $this->size() > $max && microtime(true) < $until) {
                $end = $this->oldestDayEnd($today);
                if ($end === null) {
                    $full = true;
                    break;
                }
                $old = array_keys(array_filter($this->partitions(), fn($b) => is_int($b) && $b <= $end * 1000));
                if ($old) {
                    $this->db->pdo()->exec('ALTER TABLE logs DROP PARTITION ' . implode(', ', $old));
                } else { // no partitions, or late logs that landed in a newer one
                    $this->purge('logs', 'ts', $end * 1000);
                }
                $this->purge('rollup', 'bucket', $end); // or the charts would count logs that are gone
                $this->db->meta('cap_until', (string) $end);
                if (!$old) { // after a delete the size shrinks with a delay, so look again next time before taking another day
                    $this->db->all('ANALYZE TABLE logs');
                    break;
                }
            }
            $this->db->meta('disk_full', $full ? '1' : '');
        });
    }

    /** End of the oldest day before today that has logs, in seconds. */
    private function oldestDayEnd(int $today): ?int
    {
        $ts = null; // MIN(ts) alone would read a whole index, as every index starts with client_id
        foreach ($this->db->all('SELECT id FROM clients') as $c) {
            $first = $this->db->value('SELECT MIN(ts) FROM logs WHERE client_id = ?', [$c['id']]);
            $ts = $first === null ? $ts : min($ts ?? PHP_INT_MAX, (int) $first);
        }
        $end = $ts === null ? null : (intdiv($ts, self::DAY * 1000) + 1) * self::DAY;
        return $end !== null && $end <= $today ? $end : null;
    }

    /** Bytes used by all tables, as hosting panels count them. */
    public function size(): int
    {
        $this->db->freshSizes();
        return (int) $this->db->value('SELECT SUM(DATA_LENGTH + INDEX_LENGTH) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()');
    }

    /** True while the size limit is reached and only today's logs are left. */
    public function full(): bool
    {
        return $this->db->meta('disk_full') === '1';
    }

    /** Lets only one request do the work. Others wait up to $wait seconds, then skip it. */
    private function once(string $name, int $wait, callable $fn): void
    {
        $lock = substr('pml_' . $name . '_' . md5((string) $this->db->value('SELECT DATABASE()')), 0, 60);
        if ((int) $this->db->value('SELECT GET_LOCK(?, ?)', [$lock, $wait]) === 1) {
            try {
                $fn();
            } finally {
                $this->db->value('SELECT RELEASE_LOCK(?)', [$lock]);
            }
        }
    }

    /** @return string[] what was done, for bin/rotate.php */
    public function rotate(?int $now = null, int $seconds = 300, int $wait = 30): array
    {
        // One lock for upgrades, the daily cleanup and bin/rotate.php, because all of them change partitions.
        $done = ['another cleanup is running'];
        $this->once('rotate', $wait, function () use (&$done, $now, $seconds) {
            $done = $this->rotateLocked($now, $seconds);
            $this->db->meta('rotate_error', '');
        });
        return $done;
    }

    private function rotateLocked(?int $now, int $seconds): array
    {
        $now ??= time();
        $today = intdiv($now, self::DAY) * self::DAY;
        // Whole UTC days are dropped, and today counts as one, so nothing gets older than retention_days.
        $cutoff = $today - ($this->config['retention_days'] - 1) * self::DAY;
        $done = [];

        if ($parts = $this->partitions()) {
            $bounds = array_filter($parts, 'is_int');
            $next = $bounds ? intdiv(max($bounds), 1000) : $cutoff;
            $new = [];
            for ($d = $next; $d <= $today + self::AHEAD * self::DAY; $d += self::DAY) {
                $new[] = sprintf('PARTITION p%s VALUES LESS THAN (%d)', gmdate('Ymd', $d), ($d + self::DAY) * 1000);
            }
            if ($new) {
                $this->db->pdo()->exec('ALTER TABLE logs REORGANIZE PARTITION pmax INTO ('
                    . implode(', ', $new) . ', PARTITION pmax VALUES LESS THAN MAXVALUE)');
                $done[] = count($new) . ' partition(s) added';
            }
            $old = array_keys(array_filter($this->partitions(), fn($b) => is_int($b) && $b <= $cutoff * 1000));
            if ($old) {
                $this->db->pdo()->exec('ALTER TABLE logs DROP PARTITION ' . implode(', ', $old));
                $done[] = count($old) . ' old partition(s) dropped';
            }
        } else {
            $done[] = $this->purge('logs', 'ts', $cutoff * 1000) . ' old log(s) deleted';
        }

        $done[] = $this->purge('rollup', 'bucket', $cutoff) . ' old volume count(s) deleted';
        $done[] = $this->purge('samples', 'ts', $cutoff) . ' old sample(s) deleted';
        if ($n = (new Sources($this->db))->finishDeleting($seconds)) {
            $done[] = "$n deleted source(s) cleaned up";
        }
        $this->purge('login_failures', 'at', $now - self::DAY);
        $this->db->meta('last_rotate', (string) $now);
        return $done;
    }

    /** @return array<string,int|string> name => upper bound */
    public function partitions(): array
    {
        $out = [];
        foreach ($this->db->all("SELECT PARTITION_NAME p, PARTITION_DESCRIPTION d FROM information_schema.PARTITIONS
            WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'logs' AND PARTITION_NAME IS NOT NULL
            ORDER BY PARTITION_ORDINAL_POSITION") as $r) {
            $out[$r['p']] = ctype_digit((string) $r['d']) ? (int) $r['d'] : 'max';
        }
        return $out;
    }

    /** @return string[] problems worth showing to the admin */
    public function warnings(): array
    {
        $w = [];
        if ($e = $this->db->meta('rotate_error')) {
            $w[] = "Old logs could not be removed: $e";
        }
        if ($this->full()) {
            $w[] = "The database has reached its limit of {$this->config['max_db_mb']} MB with today's logs alone, so new logs are refused. Raise max_db_mb in config.php, or send less.";
        } elseif (($until = (int) $this->db->meta('cap_until')) > time() - $this->config['retention_days'] * self::DAY) {
            $w[] = 'Logs from before ' . gmdate('d M Y', $until) . " (UTC) were deleted early to stay under {$this->config['max_db_mb']} MB.";
        }
        if (!$this->partitions()) {
            $w[] = 'This database does not support partitions. Old logs are deleted in batches, which is slower.';
        }
        return $w;
    }

    private function purge(string $table, string $col, int $before): int
    {
        $total = 0;
        do {
            $n = $this->db->run("DELETE FROM $table WHERE $col < ? LIMIT 5000", [$before])->rowCount();
            $total += $n;
        } while ($n === 5000);
        return $total;
    }
}
