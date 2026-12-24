<?php
namespace PushMyLog\Ingest;

/**
 * Unwraps container logs to the line the app wrote, and keeps container, image and stream as fields.
 *
 * Understands Docker's json-file, Podman's k8s-file (the CRI format), "docker logs -t", "docker compose logs",
 * journald, and the records that Vector, Fluent Bit and Fluentd make from Docker.
 */
final class ContainerParser
{
    private const TIME = '\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)';
    private const NAMES = [
        'container' => ['container_name', 'CONTAINER_NAME', 'container'],
        'container_id' => ['container_id', 'CONTAINER_ID_FULL', 'CONTAINER_ID'],
        'image' => ['image', 'IMAGE_NAME', 'container_image', 'image_name'],
        'stream' => ['stream', 'source'],
    ];
    /** Long or repeated fields that shippers add to every line. */
    private const NOISE = ['label', 'labels', 'attrs', 'container_created_at', 'CONTAINER_TAG', 'SYSLOG_IDENTIFIER', 'PRIORITY', 'time', 'timestamp', 'CONTAINER_PARTIAL_MESSAGE'];

    public static function unwrap(array $r): array
    {
        $field = null;
        foreach (['message', 'log', 'MESSAGE'] as $k) {
            if (is_string($r[$k] ?? null)) {
                $field = $k;
                break;
            }
        }
        if ($field === null) {
            return $r;
        }
        $text = self::plain(rtrim($r[$field], "\r\n")); // compose also colours its own prefix
        $ts = $r['ts'] ?? $r['time'] ?? $r['timestamp'] ?? $r['__REALTIME_TIMESTAMP'] ?? $r['date'] ?? null;
        unset($r[$field], $r['ts'], $r['date']);
        $out = [];

        // The wrapper itself, when a file tailer sent it as text
        if (str_starts_with($text, '{"log":') && is_array($j = json_decode($text, true)) && is_string($j['log'] ?? null)) {
            [$text, $ts] = [rtrim($j['log'], "\r\n"), $j['time'] ?? $ts];
            $r['stream'] = $j['stream'] ?? null;
        } elseif (preg_match('/^(' . self::TIME . ') (stdout|stderr) ([FP]) ?(.*)$/s', $text, $m)) {
            [, $ts, $r['stream'], $part, $text] = $m;
            $out += $part === 'P' ? ['partial' => true] : [];
        } else {
            // Compose: "web-1  | text". A custom container name has no number, so then a time must follow.
            if (preg_match('/^([A-Za-z0-9][\w.\-]*-\d+|[A-Za-z0-9][\w.\-]*(?= +\| ' . self::TIME . ' )) +\| (.*)$/s', $text, $m)) {
                [, $r['container_name'], $text] = $m;
            }
            if (preg_match('/^(' . self::TIME . ') (.*)$/s', $text, $m)) {
                [, $ts, $text] = $m;
            }
        }

        foreach (self::NAMES as $to => $names) {
            foreach ($names as $n) {
                if (is_string($r[$n] ?? null) && $r[$n] !== '') {
                    $out[$to] ??= $r[$n];
                }
                unset($r[$n]);
            }
        }
        // .../containers/<id>/<id>-json.log and .../overlay-containers/<id>/userdata/ctr.log
        if (!isset($out['container_id']) && preg_match('~/([0-9a-f]{64})/~', is_string($r['file'] ?? null) ? $r['file'] : '', $m)) {
            $out['container_id'] = $m[1];
        }
        if (isset($out['container_id'])) {
            $out['container_id'] = substr($out['container_id'], 0, 12);
        }
        if (isset($out['container'])) {
            $out['container'] = ltrim($out['container'], '/');
        }
        $app = $out['container'] ?? $out['container_id'] ?? null;
        $host = $r['host'] ?? $r['_HOSTNAME'] ?? null;
        // Journald marks all of stderr as "error". The text itself is a better guide to the level.
        $r = array_filter(array_diff_key($r, array_flip(self::NOISE)), fn($k) => !str_starts_with((string) $k, '_'), ARRAY_FILTER_USE_KEY);

        $text = self::plain($text); // again, for text that was inside JSON
        if (str_starts_with($text, '{') && is_array($j = json_decode($text, true))) { // apps that log JSON
            $r = ($ts !== null ? array_diff_key($j, ['ts' => 1, 'time' => 1, 'timestamp' => 1, '@timestamp' => 1]) : $j) + $r;
        } else {
            $r['message'] = $text;
        }
        return $out + array_filter(['ts' => $ts, 'host' => $host], fn($v) => $v !== null) + $r + ($app !== null ? ['app' => $app] : []);
    }

    /** Without terminal colours */
    private static function plain(string $s): string
    {
        return preg_replace('/\x1b\[[0-9;]*[A-Za-z]/', '', $s);
    }
}
