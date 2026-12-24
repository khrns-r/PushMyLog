<?php
namespace PushMyLog\Web;

/** Reads ?range=1h, or ?from= and ?to= in milliseconds. A range always applies. */
final class TimeRange
{
    public const PRESETS = ['15m' => 900, '1h' => 3600, '6h' => 21600, '24h' => 86400, '3d' => 259200, '7d' => 604800, '14d' => 1209600, '30d' => 2592000];

    private function __construct(public readonly int $from, public readonly int $to, public readonly ?string $preset)
    {
    }

    public static function read(iterable|\ArrayAccess $q, int $maxDays): self
    {
        $from = (int) ($q['from'] ?? 0);
        $to = (int) ($q['to'] ?? 0);
        if ($from > 0 && $to > $from) {
            return new self(max($from, $to - $maxDays * 86400000), $to, null);
        }
        $preset = is_string($q['range'] ?? null) && isset(self::PRESETS[$q['range']]) ? $q['range'] : '1h';
        $now = (int) (microtime(true) * 1000);
        return new self($now - self::PRESETS[$preset] * 1000, $now, $preset);
    }

    /** @return string[] presets that fit the retention */
    public static function presets(int $maxDays): array
    {
        return array_keys(array_filter(self::PRESETS, fn($s) => $s <= $maxDays * 86400));
    }
}
