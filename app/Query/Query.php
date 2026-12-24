<?php
namespace PushMyLog\Query;

use QueryTranslator\Languages\Galach\Parser;
use QueryTranslator\Languages\Galach\TokenExtractor\Full;
use QueryTranslator\Languages\Galach\Tokenizer;

/**
 * A compiled search:   <filter> [| count by f[, f] | top N f | timechart 5m [by f]]
 */
final class Query
{
    private const MAX_LENGTH = 1000;

    public string $where = '1=1';
    public array $params = [];
    public bool $rollupSafe = true;
    /** rows, table or series */
    public string $kind = 'rows';
    /** @var string[] field names as typed */
    public array $by = [];
    public int $limit = 100;
    public ?int $step = null;

    public static function parse(string $text): self
    {
        $text = trim(mb_scrub($text, 'UTF-8'));
        if (mb_strlen($text) > self::MAX_LENGTH) {
            throw new QueryError('That search is too long.');
        }
        [$filter, $pipe] = self::split($text);
        $q = new self();
        if ($filter !== '') {
            $tree = (new Parser())->parse((new Tokenizer(new Full()))->tokenize($filter));
            $gen = new SqlGenerator();
            $q->where = $gen->where($tree->rootNode);
            $q->params = $gen->params;
            $q->rollupSafe = $gen->rollupSafe;
        }
        if ($pipe !== null) {
            $q->pipe($pipe);
        }
        return $q;
    }

    private function pipe(string $p): void
    {
        $field = '[A-Za-z_][\w.\-]*';
        if (preg_match("/^count\\s+by\\s+($field(?:\\s*,\\s*$field)?)$/i", $p, $m)) {
            $this->kind = 'table';
            $this->by = preg_split('/\s*,\s*/', $m[1]);
        } elseif (preg_match("/^top\\s+(\\d{1,3})\\s+($field)$/i", $p, $m)) {
            $this->kind = 'table';
            $this->limit = max(1, min(500, (int) $m[1]));
            $this->by = [$m[2]];
        } elseif (preg_match("/^timechart(?:\\s+(\\d{1,4})([mhd]))?(?:\\s+by\\s+($field))?$/i", $p, $m)) {
            $this->kind = 'series';
            $this->step = ($m[1] ?? '') !== '' ? max(1, (int) $m[1]) * ['m' => 60, 'h' => 3600, 'd' => 86400][strtolower($m[2])] : null;
            $this->by = isset($m[3]) ? [$m[3]] : [];
        } else {
            throw new QueryError('After "|" use: count by host, top 10 app, or timechart 5m by level.');
        }
        foreach ($this->by as $f) {
            (new SqlGenerator())->field($f); // checks the name
        }
    }

    /** Splits on the first single "|" outside quotes. "||" means OR and stays in the filter. */
    private static function split(string $s): array
    {
        $quoted = false;
        for ($i = 0, $n = strlen($s); $i < $n; $i++) {
            if ($s[$i] === '\\') {
                $i++;
            } elseif ($s[$i] === '"') {
                $quoted = !$quoted;
            } elseif ($s[$i] === '|' && !$quoted) {
                if (($s[$i + 1] ?? '') === '|') {
                    $i++;
                    continue;
                }
                return [trim(substr($s, 0, $i)), trim(substr($s, $i + 1))];
            }
        }
        return [$s, null];
    }
}
