<?php
namespace PushMyLog\Ingest;

use PushMyLog\HttpError;
use PushMyLog\Store\Sources;
use PushMyLog\Store\Db;
use PushMyLog\Store\LogWriter;
use PushMyLog\Store\Schema;

final class IngestController
{
    /** Older URLs. The type set on the source decides how lines are read, not the URL. */
    private const OLD_PATHS = ['generic', 'vector', 'fluentbit', 'fluentd', 'nginx', 'apache', 'syslog'];

    public function __construct(private readonly Db $db, private readonly array $config)
    {
    }

    /** @return array{accepted:int,stored:int,unparsed:int} */
    public function handle(string $path, string $body, array $server, array $query): array
    {
        $isMetrics = $path === 'metrics';
        if (!$isMetrics && $path !== '' && !in_array($path, self::OLD_PATHS, true)) {
            throw new HttpError(404, 'Send logs to /ingest and metrics to /ingest/metrics.');
        }
        try {
            return $this->accept($isMetrics, $body, $server, $query);
        } catch (\PDOException $e) {
            error_log('PushMyLog ingest: ' . $e->getMessage());
            if ($e->getCode() === '42S22') { // new files, old table
                try {
                    (new Schema($this->db, $this->config))->upgradeIfNeeded();
                } catch (\Throwable $u) { // still answer 503, or the shipper would drop this batch
                    error_log('PushMyLog upgrade: ' . $u->getMessage());
                }
            }
            // 503 is the one code that Vector, Fluent Bit and Fluentd all retry by default.
            throw new HttpError(503, 'Storage is busy. Please retry.', 5);
        }
    }

    private function accept(bool $isMetrics, string $body, array $server, array $query): array
    {
        $key = $server['HTTP_X_API_KEY'] ?? preg_replace('/^Bearer\s+/i', '',
            $server['HTTP_AUTHORIZATION'] ?? $server['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        $source = $key !== '' ? (new Sources($this->db))->byKey($key) : null;
        if (!$source) {
            throw new HttpError(401, 'Missing or wrong API key.');
        }

        $limits = $this->config['limits'];
        $declared = (int) ($server['CONTENT_LENGTH'] ?? 0);
        if (max($declared, strlen($body)) > $limits['body_bytes'] || ($declared > 0 && $body === '')) {
            throw new HttpError(413, "Send at most {$limits['body_bytes']} bytes per request.");
        }
        if ($source['used'] >= $source['daily_quota']) {
            throw new HttpError(429, 'Daily quota reached.', min(3600, 86400 - time() % 86400));
        }

        if ((new Schema($this->db, $this->config))->full()) {
            throw new HttpError(429, 'The database is full.', 600);
        }

        $decoder = new Decoder($limits);
        $records = $decoder->decode($body, $server['HTTP_CONTENT_ENCODING'] ?? '', $server['CONTENT_TYPE'] ?? '');
        $text = fn(string $k) => is_string($query[$k] ?? null) ? trim($query[$k]) : '';
        $normalizer = new Normalizer($source['type'], $this->config, ['host' => $text('host'), 'app' => $text('app'), 'tz' => $text('tz')], (int) (microtime(true) * 1000));
        $writer = new LogWriter($this->db, (int) $source['id']);

        if ($isMetrics) {
            $only = array_filter(array_map('trim', explode(',', $text('only'))), 'strlen');
            $items = array_merge(...array_map(fn($r) => $normalizer->samples($r, $only), $records));
            $stored = $items ? $writer->storeSamples($items, strlen($body)) : 0;
        } else {
            $items = array_map($normalizer->log(...), $records);
            $stored = $items ? $writer->store($items, strlen($body)) : 0;
        }
        return ['accepted' => count($items), 'stored' => $stored, 'unparsed' => $decoder->unparsed];
    }
}
