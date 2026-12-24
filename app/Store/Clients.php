<?php
namespace PushMyLog\Store;

final class Clients
{
    public function __construct(private readonly Db $db)
    {
    }

    public function all(): array
    {
        $keys = [];
        foreach ($this->db->all('SELECT id, client_id, hint, created_at FROM api_keys ORDER BY id') as $k) {
            $keys[$k['client_id']][] = $k;
        }
        $rows = $this->db->all('SELECT c.*, COALESCE(u.n, 0) today, COALESCE(u.bytes, 0) today_bytes,
              (SELECT MAX(last_at) FROM usage_daily x WHERE x.client_id = c.id) last_at
            FROM clients c LEFT JOIN usage_daily u ON u.client_id = c.id AND u.day = ? ORDER BY c.name', [gmdate('Y-m-d')]);
        return array_map(fn($c) => $c + ['keys' => $keys[$c['id']] ?? []], $rows);
    }

    /** @return ?array{id:int,daily_quota:int,used:int} */
    public function byKey(string $key): ?array
    {
        return $this->db->all('SELECT c.id, c.daily_quota, COALESCE(u.n, 0) used
            FROM api_keys k JOIN clients c ON c.id = k.client_id
            LEFT JOIN usage_daily u ON u.client_id = c.id AND u.day = ?
            WHERE k.key_hash = ? AND c.active = 1', [gmdate('Y-m-d'), hash('sha256', $key, true)])[0] ?? null;
    }

    public function create(string $name, int $quota): int
    {
        $this->db->run('INSERT INTO clients (name, daily_quota) VALUES (?, ?)', [$name, $quota]);
        return (int) $this->db->pdo()->lastInsertId();
    }

    public function update(int $id, int $quota, bool $active): void
    {
        $this->db->run('UPDATE clients SET daily_quota = ?, active = ? WHERE id = ?', [$quota, (int) $active, $id]);
    }

    /** The full key is returned once and only its hash is stored. */
    public function addKey(int $clientId): string
    {
        $key = 'pml_' . bin2hex(random_bytes(20));
        $this->db->run('INSERT INTO api_keys (client_id, key_hash, hint, created_at)
            SELECT id, ?, ?, ? FROM clients WHERE id = ?', [hash('sha256', $key, true), substr($key, -4), time(), $clientId]);
        return $key;
    }

    public function revokeKey(int $keyId): void
    {
        $this->db->run('DELETE FROM api_keys WHERE id = ?', [$keyId]);
    }
}
