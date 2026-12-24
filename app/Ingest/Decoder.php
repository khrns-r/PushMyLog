<?php
namespace PushMyLog\Ingest;

use PushMyLog\HttpError;

/** Turns a request body into records: gzip or plain, JSON array, NDJSON, one object, or text lines. */
final class Decoder
{
    private const DEPTH = 512;
    private const FLAGS = JSON_BIGINT_AS_STRING | JSON_INVALID_UTF8_SUBSTITUTE;

    public int $unparsed = 0;

    public function __construct(private readonly array $limits)
    {
    }

    /** @return array<int,array<string,mixed>> */
    public function decode(string $body, string $encoding, string $type): array
    {
        // Trust the magic bytes: some hosts unzip the body but leave the header in place.
        if (str_starts_with($body, "\x1f\x8b")) {
            $body = $this->inflate($body);
        } elseif (!in_array(strtolower($encoding), ['', 'identity', 'gzip'], true)) {
            throw new HttpError(415, 'Only gzip or uncompressed bodies are supported.');
        }
        $body = trim(preg_replace('/^\xEF\xBB\xBF/', '', $body));
        if ($body === '') {
            return [];
        }

        if ($body[0] === '[') {
            $list = json_decode($body, true, self::DEPTH, self::FLAGS);
            if (is_array($list)) {
                return $this->limit(array_map(fn($r) => is_array($r) ? $r : ['message' => $this->text($r)], $list));
            }
        }
        if ($body[0] === '{') {
            $one = json_decode($body, true, self::DEPTH, self::FLAGS);
            if (is_array($one)) {
                return [$one];
            }
        }

        $lines = $this->limit(preg_split('/\r?\n/', $body, -1, PREG_SPLIT_NO_EMPTY));
        $isText = str_starts_with($type, 'text/plain');
        return array_map(function (string $line) use ($isText) {
            $r = !$isText || $line[0] === '{' ? json_decode($line, true, self::DEPTH, self::FLAGS) : null;
            if (is_array($r)) {
                return $r;
            }
            // Keep a damaged line as text. Rejecting the batch would lose the good lines too.
            $this->unparsed += $isText ? 0 : 1;
            return ['message' => mb_scrub($line, 'UTF-8')];
        }, $lines);
    }

    private function inflate(string $gz): string
    {
        $ctx = inflate_init(ZLIB_ENCODING_GZIP);
        $out = '';
        foreach (str_split($gz, 8192) as $chunk) {
            $part = @inflate_add($ctx, $chunk);
            if ($part === false) {
                throw new HttpError(400, 'The gzip body is damaged.');
            }
            $out .= $part;
            if (strlen($out) > $this->limits['inflated_bytes']) {
                throw new HttpError(413, 'The unzipped body is too large.');
            }
        }
        if (inflate_get_status($ctx) !== ZLIB_STREAM_END) {
            throw new HttpError(400, 'The gzip body is incomplete.');
        }
        return $out;
    }

    private function limit(array $items): array
    {
        if (count($items) > $this->limits['events']) {
            throw new HttpError(413, "Send at most {$this->limits['events']} events per request.");
        }
        return array_values($items);
    }

    private function text(mixed $v): string
    {
        return is_string($v) ? $v : (string) json_encode($v);
    }
}
