<?php
namespace PushMyLog\Store;

use PushMyLog\Ingest\Normalizer;
use PushMyLog\SourceType;

/** Stores what the guard noticed in the built-in source, so it can be searched like any other log. */
final class GuardLog
{
    public function __construct(private readonly Db $db, private readonly array $config)
    {
    }

    /**
     * @param array<int,array> $events as the guard writes them to guard.log
     * @return int events stored; none while the source is paused, over its daily limit, or the database is full
     */
    public function store(array $events): int
    {
        $source = $this->db->all('SELECT c.id, c.daily_quota, COALESCE(u.n, 0) used
            FROM clients c LEFT JOIN usage_daily u ON u.client_id = c.id AND u.day = ?
            WHERE c.type = ? AND c.active = 1', [gmdate('Y-m-d'), SourceType::GUARD])[0] ?? null;
        if (!$events || !$source || $source['used'] >= $source['daily_quota'] || (new Schema($this->db, $this->config))->full()) {
            return 0;
        }
        $normalizer = new Normalizer(SourceType::GUARD, $this->config,
            ['host' => (string) parse_url($this->config['url'], PHP_URL_HOST), 'app' => 'guard'], (int) (microtime(true) * 1000));
        $records = array_map(self::record(...), $events);
        return (new LogWriter($this->db, (int) $source['id']))
            ->store(array_map($normalizer->log(...), $records), strlen(json_encode($records, JSON_INVALID_UTF8_SUBSTITUTE)));
    }

    private static function record(array $e): array
    {
        return [
            'event_id' => bin2hex(random_bytes(16)), // the same visitor can do the same thing twice in a second
            'time' => $e['time'],
            'level' => match ($e['type']) { 'BAN' => 'warning', 'BAN_SKIPPED' => 'error', default => 'notice' },
            'message' => rtrim("{$e['type']} {$e['ip']} {$e['method']} {$e['path']} {$e['detail']}"),
            'client_ip' => $e['ip'], // the name access logs use too
            'event' => $e['type'],
        ] + array_diff_key($e, ['ip' => 1, 'type' => 1]);
    }
}
