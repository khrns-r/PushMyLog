<?php
namespace PushMyLog;

/** Severity as syslog numbers: 0 is most severe, 7 is debug. */
final class Level
{
    public const NAMES = ['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'];
    /** Chart groups, most severe first. */
    public const GROUPS = ['error' => [0, 3], 'warning' => [4, 4], 'info' => [5, 6], 'debug' => [7, 7]];

    private const ALIASES = [
        'emerg' => 0, 'panic' => 0, 'crit' => 2, 'fatal' => 2, 'severe' => 3, 'err' => 3, 'e' => 3,
        'warn' => 4, 'w' => 4, 'information' => 6, 'informational' => 6, 'i' => 6,
        'dbg' => 7, 'trace' => 7, 'verbose' => 7, 'd' => 7,
    ];

    public static function parse(mixed $v): ?int
    {
        if (is_int($v) || is_float($v) || (is_string($v) && ctype_digit($v))) {
            $n = (int) $v;
            return match (true) {
                $n >= 0 && $n <= 7 => $n,                                          // syslog
                $n >= 10 && $n <= 60 => [1 => 7, 7, 6, 4, 3, 2][intdiv($n, 10)],   // pino, bunyan
                $n >= 100 && $n <= 600 => match (true) {                           // Monolog
                    $n >= 600 => 0, $n >= 550 => 1, $n >= 500 => 2, $n >= 400 => 3,
                    $n >= 300 => 4, $n >= 250 => 5, $n >= 200 => 6, default => 7,
                },
                default => null,
            };
        }
        if (!is_string($v)) {
            return null;
        }
        $s = strtolower(trim($v, " \t[]<>:"));
        $i = array_search($s, self::NAMES, true);
        return $i !== false ? $i : (self::ALIASES[$s] ?? null);
    }

    /** Only trusts clear markers near the start: [error], ERROR, "level=warn". */
    public static function guess(string $message): int
    {
        $head = substr($message, 0, 160);
        $words = 'emerg(?:ency)?|alert|crit(?:ical)?|fatal|err(?:or)?|warn(?:ing)?|notice|info|debug|trace';
        if (preg_match("/\\[(?:[\\w.-]+[:.])?($words)\\]|\\blevel=\"?($words)\\b|^($words):/i", $head, $m)
            || preg_match('/\b(' . strtoupper($words) . ')\b/', $head, $m)) {
            return self::parse(end($m)) ?? 6;
        }
        return 6;
    }

    public static function name(int $n): string
    {
        return self::NAMES[$n] ?? 'info';
    }

    public static function group(int $n): string
    {
        foreach (self::GROUPS as $name => [$lo, $hi]) {
            if ($n >= $lo && $n <= $hi) {
                return $name;
            }
        }
        return 'info';
    }
}
