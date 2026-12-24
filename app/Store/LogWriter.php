<?php
namespace PushMyLog\Store;

use PushMyLog\HttpError;

final class LogWriter
{
    private const CHUNK = 500;

    public function __construct(private readonly Db $db, private readonly int $clientId)
    {
    }

    /**
     * Stores a batch, its per-minute counts and its usage in one transaction.
     * A repeated batch is recognised by (ts, event_id) and counted once.
     *
     * @param array<int,array{ts:int,event_id:string,received_at:int,level:int,host:string,app:string,message:string,attrs:?string}> $events
     * @return int rows actually added
     */
    public function store(array $events, int $bytes): int
    {
        $byKey = [];
        foreach ($events as $e) {
            $byKey[$e['ts'] . ':' . $e['event_id']] = $e;
        }

        return $this->db->transaction(function () use ($byKey, $bytes) {
            $this->lockClient();
            foreach (array_chunk($byKey, self::CHUNK) as $chunk) {
                $params = [$this->clientId];
                foreach ($chunk as $e) {
                    array_push($params, $e['ts'], $e['event_id']);
                }
                $in = implode(',', array_fill(0, count($chunk), '(?,?)'));
                foreach ($this->db->all("SELECT ts, event_id FROM logs WHERE client_id = ? AND (ts, event_id) IN ($in)", $params) as $r) {
                    unset($byKey[$r['ts'] . ':' . $r['event_id']]);
                }
            }

            $counts = [];
            foreach (array_chunk($byKey, self::CHUNK) as $chunk) {
                $params = [];
                foreach ($chunk as $e) {
                    array_push($params, $this->clientId, $e['ts'], $e['event_id'], $e['received_at'],
                        $e['level'], $e['host'], $e['app'], $e['message'], $e['attrs']);
                    $bucket = intdiv($e['ts'], 60000) * 60;
                    // Host and app compare case-insensitively in MySQL, so ON DUPLICATE merges any case variants.
                    $counts["$bucket\0{$e['host']}\0{$e['app']}\0{$e['level']}"] ??= [$bucket, $e['host'], $e['app'], $e['level'], 0];
                    $counts["$bucket\0{$e['host']}\0{$e['app']}\0{$e['level']}"][4]++;
                }
                $this->db->run('INSERT INTO logs (client_id, ts, event_id, received_at, level, host, app, message, attrs) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?,?,?,?,?,?,?,?,?)')), $params);
            }

            ksort($counts); // same lock order in every writer
            foreach (array_chunk($counts, self::CHUNK) as $chunk) {
                $params = [];
                foreach ($chunk as $c) {
                    array_push($params, $this->clientId, ...$c);
                }
                $this->db->run('INSERT INTO rollup (client_id, bucket, host, app, level, n) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?,?,?,?,?,?)'))
                    . ' ON DUPLICATE KEY UPDATE n = n + VALUES(n)', $params);
            }

            $this->touch(count($byKey), $bytes);
            return count($byKey);
        });
    }

    /** @param array<int,array{ts:int,host:string,name:string,value:float}> $samples */
    public function storeSamples(array $samples, int $bytes): int
    {
        return $this->db->transaction(function () use ($samples, $bytes) {
            $this->lockClient();
            foreach (array_chunk($samples, self::CHUNK) as $chunk) {
                $params = [];
                foreach ($chunk as $s) {
                    array_push($params, $this->clientId, $s['name'], $s['host'], $s['ts'], $s['value']);
                }
                $this->db->run('INSERT INTO samples (client_id, name, host, ts, value) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?,?,?,?,?)'))
                    . ' ON DUPLICATE KEY UPDATE value = VALUES(value)', $params);
            }
            $this->touch(count($samples), $bytes);
            return count($samples);
        });
    }

    /** Makes a delete wait for running writes, so it cannot leave rows behind. */
    private function lockClient(): void
    {
        if ($this->db->value('SELECT 1 FROM clients WHERE id = ? AND active = 1 LOCK IN SHARE MODE', [$this->clientId]) === null) {
            throw new HttpError(401, 'This client is paused or deleted.');
        }
    }

    private function touch(int $n, int $bytes): void
    {
        $this->db->run('INSERT INTO usage_daily (client_id, day, n, bytes, last_at) VALUES (?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE n = n + VALUES(n), bytes = bytes + VALUES(bytes), last_at = VALUES(last_at)',
            [$this->clientId, gmdate('Y-m-d'), $n, $bytes, time()]);
    }
}
