<?php
namespace PushMyLog\Store;

/** Creates tables and keeps the daily partitions rolling. Safe to run repeatedly. */
final class Schema
{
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
        if (!$this->partitions()) {
            try {
                $this->db->pdo()->exec('ALTER TABLE logs PARTITION BY RANGE (ts) (PARTITION pmax VALUES LESS THAN MAXVALUE)');
            } catch (\PDOException) {
                // No partition support on this host: rotate() falls back to batched deletes.
            }
        }
        $this->rotate();
    }

    /** @return string[] what was done, for cron output */
    public function rotate(?int $now = null): array
    {
        $now ??= time();
        $today = intdiv($now, self::DAY) * self::DAY;
        $cutoff = $today - $this->config['retention_days'] * self::DAY;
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

        $done[] = $this->purge('rollup', 'bucket', $today - $this->config['rollup_days'] * self::DAY) . ' old rollup row(s) deleted';
        $done[] = $this->purge('samples', 'ts', $today - $this->config['metrics_days'] * self::DAY) . ' old sample(s) deleted';
        if ($n = (new Clients($this->db))->finishDeleting(300)) {
            $done[] = "$n deleted client(s) cleaned up";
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
        if (time() - (int) $this->db->meta('last_rotate') > 26 * 3600) {
            $w[] = 'The daily cron job has not run for over a day, so old logs are not being removed.';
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
