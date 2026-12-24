<?php
namespace PushMyLog\Store;

use PushMyLog\SourceType;

/** A source is one kind of log with its own keys. The table is still called "clients", its name before 0.3.0. */
final class Sources
{
    /** Values of clients.active */
    private const PAUSED = 0;
    private const ACTIVE = 1;
    private const DELETING = 2;

    /** Tables with a client_id. The source row itself goes last. */
    private const OWNED = ['api_keys', 'logs', 'rollup', 'samples', 'usage_daily'];

    public function __construct(private readonly Db $db)
    {
    }

    /** The guard's own source comes last. Includes sources whose deletion is still running; those have deleting = true. */
    public function all(): array
    {
        $keys = [];
        foreach ($this->db->all('SELECT id, client_id, hint, created_at FROM api_keys ORDER BY id') as $k) {
            $keys[$k['client_id']][] = $k;
        }
        $rows = $this->db->all('SELECT c.*, COALESCE(u.n, 0) today, COALESCE(u.bytes, 0) today_bytes,
              (SELECT MAX(last_at) FROM usage_daily x WHERE x.client_id = c.id) last_at
            FROM clients c LEFT JOIN usage_daily u ON u.client_id = c.id AND u.day = ? ORDER BY c.type = ?, c.name', [gmdate('Y-m-d'), SourceType::GUARD]);
        return array_map(fn($c) => ['active' => (int) $c['active'] === self::ACTIVE, 'deleting' => (int) $c['active'] === self::DELETING,
                'builtin' => $c['type'] === SourceType::GUARD]
            + $c + ['keys' => $keys[$c['id']] ?? []], $rows);
    }

    /** @return ?array{id:int,type:string,daily_quota:int,used:int} */
    public function byKey(string $key): ?array
    {
        return $this->db->all('SELECT c.id, c.type, c.daily_quota, COALESCE(u.n, 0) used
            FROM api_keys k JOIN clients c ON c.id = k.client_id
            LEFT JOIN usage_daily u ON u.client_id = c.id AND u.day = ?
            WHERE k.key_hash = ? AND c.active = 1', [gmdate('Y-m-d'), hash('sha256', $key, true)])[0] ?? null;
    }

    /** The guard's own source has no keys and a fixed type, and cannot be deleted. */
    public function isBuiltIn(int $id): bool
    {
        return $this->db->value('SELECT 1 FROM clients WHERE id = ? AND type = ?', [$id, SourceType::GUARD]) !== null;
    }

    public function create(string $name, string $type, int $quota): int
    {
        $this->db->run('INSERT INTO clients (name, type, daily_quota) VALUES (?, ?, ?)', [$name, $type, $quota]);
        return (int) $this->db->pdo()->lastInsertId();
    }

    public function update(int $id, string $type, int $quota, bool $active): void
    {
        $this->db->run('UPDATE clients SET type = ?, daily_quota = ?, active = ? WHERE id = ? AND active <> ?',
            [$type, $quota, $active ? self::ACTIVE : self::PAUSED, $id, self::DELETING]);
    }

    /** The full key is returned once and only its hash is stored. */
    public function addKey(int $sourceId): string
    {
        $key = 'pml_' . bin2hex(random_bytes(20));
        $this->db->run('INSERT INTO api_keys (client_id, key_hash, hint, created_at)
            SELECT id, ?, ?, ? FROM clients WHERE id = ? AND active <> ?',
            [hash('sha256', $key, true), substr($key, -4), time(), $sourceId, self::DELETING]);
        return $key;
    }

    public function revokeKey(int $keyId): void
    {
        $this->db->run('DELETE FROM api_keys WHERE id = ?', [$keyId]);
    }

    /**
     * Stops the source at once, then removes its data in batches for up to $seconds.
     * A large source may need another call; the daily cleanup finishes what is left.
     *
     * @return bool true when nothing is left
     */
    public function delete(int $id, int $seconds): bool
    {
        $this->db->run('UPDATE clients SET active = ? WHERE id = ?', [self::DELETING, $id]);
        $until = microtime(true) + $seconds;
        foreach (self::OWNED as $table) {
            do {
                $n = $this->db->run("DELETE FROM $table WHERE client_id = ? LIMIT 5000", [$id])->rowCount();
                if (microtime(true) > $until) {
                    return false;
                }
            } while ($n === 5000);
        }
        $this->db->run('DELETE FROM clients WHERE id = ? AND active = ?', [$id, self::DELETING]);
        return true;
    }

    /** @return int sources fully removed */
    public function finishDeleting(int $seconds): int
    {
        $done = 0;
        $until = microtime(true) + $seconds;
        foreach ($this->db->all('SELECT id FROM clients WHERE active = ?', [self::DELETING]) as $c) {
            $left = (int) ($until - microtime(true));
            if ($left <= 0) {
                break;
            }
            $done += (int) $this->delete((int) $c['id'], $left);
        }
        return $done;
    }
}
