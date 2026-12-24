<?php
namespace PushMyLog;

final class Config
{
    public const MAX_RETENTION_DAYS = 7;
    public const MAX_DB_MB = 600;

    /** Fills in defaults and applies the limits, so older config files keep working. */
    public static function normalize(array $c): array
    {
        $c['retention_days'] = max(1, min(self::MAX_RETENTION_DAYS, (int) ($c['retention_days'] ?? self::MAX_RETENTION_DAYS)));
        $c['max_db_mb'] = max(0, (int) ($c['max_db_mb'] ?? self::MAX_DB_MB));
        $c['guard'] = ($c['guard'] ?? []) + [
            'data_dir' => dirname(__DIR__) . '/storage/guard',
            'skip_params' => ['q'], // searching for "union select" is normal here
        ];
        return $c;
    }
}
