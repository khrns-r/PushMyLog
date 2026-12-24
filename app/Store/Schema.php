<?php
namespace PushMyLog\Store;

/** Creates tables and keeps the daily partitions rolling. Safe to run repeatedly. */
final class Schema
{
    /** Raise this when install() has something new to change in an existing database. */
    private const VERSION = '3';
    private const DAY = 86400;
    private const AHEAD = 3;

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
        $this->rotate();
        $this->db->meta('schema', self::VERSION);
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
