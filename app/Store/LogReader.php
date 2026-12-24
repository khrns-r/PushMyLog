<?php
namespace PushMyLog\Store;

use PushMyLog\Level;
use PushMyLog\Query\Query;
use PushMyLog\Query\QueryError;
use PushMyLog\Query\SqlGenerator;

/** All log reads. Bound to one source when created, so no query can forget the filter. */
final class LogReader
{
    private const MAX_BUCKETS = 1500;
    private const MAX_SERIES = 7; // one colour each in app.css, then "(other)"

    public function __construct(private readonly Db $db, private readonly int $sourceId)
    {
    }

    /** @param ?array{int,string} $before cursor: ts and hex event id */
    public function rows(Query $q, int $from, int $to, ?array $before = null, int $limit = 100): array
    {
        [$sql, $params] = $this->scope($q, $from, $to);
        if ($before) {
            $sql .= ' AND ts <= ? AND (ts < ? OR event_id < ?)';
            array_push($params, $before[0], $before[0], hex2bin($before[1]));
        }
        $rows = $this->db->all("SELECT ts, HEX(event_id) id, level, host, app, LEFT(message, 600) message
            FROM logs WHERE $sql ORDER BY ts DESC, event_id DESC LIMIT " . ($limit + 1), $params);
        return ['rows' => array_slice($rows, 0, $limit), 'more' => count($rows) > $limit];
    }

    public function one(int $ts, string $id): ?array
    {
        return $this->db->all('SELECT ts, HEX(event_id) id, received_at, level, host, app, message, attrs
            FROM logs WHERE client_id = ? AND ts = ? AND event_id = ?', [$this->sourceId, $ts, hex2bin($id)])[0] ?? null;
    }

    /** @return array<int,array{0:string[],1:int}> field values and count */
    public function table(Query $q, int $from, int $to): array
    {
        [$select, $selectParams, $rollup] = $this->fields($q->by, $q->rollupSafe);
        [$sql, $params] = $rollup ? $this->rollupScope($q, $from, $to) : $this->scope($q, $from, $to);
        $cols = implode(', ', array_map(fn($s, $i) => "$s f$i", $select, array_keys($select)));
        $names = implode(', ', array_map(fn($i) => "f$i", array_keys($select)));
        $rows = $this->db->all("SELECT $cols, " . ($rollup ? 'SUM(n)' : 'COUNT(*)') . ' c FROM ' . ($rollup ? 'rollup' : 'logs')
            . " WHERE $sql GROUP BY $names ORDER BY c DESC, $names LIMIT {$q->limit}", [...$selectParams, ...$params]);
        return array_map(fn($r) => [
            array_map(fn($f, $i) => $f === 'level' ? Level::name((int) $r["f$i"]) : (string) ($r["f$i"] ?? ''), $q->by, array_keys($q->by)),
            (int) $r['c'],
        ], $rows);
    }

    /** Counts over time. @return array{step:int,times:int[],series:array<string,int[]>} */
    public function series(Query $q, int $from, int $to, ?string $by = 'group'): array
    {
        $step = $q->step ?? self::niceStep(intdiv($to - $from, 1000));
        $start = intdiv(intdiv($from, 1000), $step) * $step;
        $buckets = intdiv(intdiv($to, 1000) - $start, $step) + 1;
        if ($buckets > self::MAX_BUCKETS) {
            throw new QueryError('That makes too many points. Use a longer interval or a shorter time range.');
        }

        $field = $by === 'group' ? 'level' : $by;
        [$select, $selectParams, $rollup] = $this->fields($field ? [$field] : [], $q->rollupSafe);
        [$sql, $params] = $rollup ? $this->rollupScope($q, $from, $to) : $this->scope($q, $from, $to);
        $time = $rollup ? "FLOOR(bucket / $step)" : 'FLOOR(ts / ' . $step * 1000 . ')';
        $rows = $this->db->all('SELECT ' . ($select ? $select[0] : "''") . " f, $time b, " . ($rollup ? 'SUM(n)' : 'COUNT(*)') . ' c FROM '
            . ($rollup ? 'rollup' : 'logs') . " WHERE $sql GROUP BY f, b LIMIT 20000", [...$selectParams, ...$params]);

        $series = $by === 'group' ? array_fill_keys(array_keys(Level::GROUPS), []) : [];
        foreach ($rows as $r) {
            $name = match (true) {
                $by === 'group' => Level::group((int) $r['f']),
                $field === 'level' => Level::name((int) $r['f']),
                $field === null => 'logs',
                default => (string) ($r['f'] ?? '') === '' ? '(none)' : (string) $r['f'],
            };
            $i = (int) $r['b'] - intdiv($start, $step);
            $series[$name][$i] = ($series[$name][$i] ?? 0) + (int) $r['c'];
        }
        if ($by !== 'group') {
            ksort($series); // same colour for the same name while the set is unchanged
        }
        if ($by !== 'group' && count($series) > self::MAX_SERIES) { // keep the biggest, sum the rest
            uasort($series, fn($a, $b) => array_sum($b) <=> array_sum($a));
            $other = [];
            foreach (array_splice($series, self::MAX_SERIES) as $s) {
                foreach ($s as $i => $n) {
                    $other[$i] = ($other[$i] ?? 0) + $n;
                }
            }
            $series['(other)'] = $other;
        }
        return [
            'step' => $step,
            'times' => array_map(fn($i) => $start + $i * $step, range(0, $buckets - 1)),
            'series' => array_map(fn($s) => array_map(fn($i) => $s[$i] ?? 0, range(0, $buckets - 1)), $series),
        ];
    }

    /** @return array<string,array{times:int[],series:array<string,array<?float>>}> one chart per metric */
    public function metrics(int $from, int $to, int $maxCharts = 24): array
    {
        [$f, $t] = [intdiv($from, 1000), intdiv($to, 1000)];
        $step = max(60, self::niceStep($t - $f));
        $names = $this->db->all('SELECT DISTINCT name FROM samples WHERE client_id = ? AND ts BETWEEN ? AND ? ORDER BY name LIMIT ' . $maxCharts,
            [$this->sourceId, $f, $t]);
        if (!$names) {
            return [];
        }
        $names = array_column($names, 'name');
        $rows = $this->db->all("SELECT name, host, FLOOR(ts / $step) b, AVG(value) v FROM samples
            WHERE client_id = ? AND name IN (" . implode(',', array_fill(0, count($names), '?')) . ') AND ts BETWEEN ? AND ?
            GROUP BY name, host, b', [$this->sourceId, ...$names, $f, $t]);
        $first = intdiv($f, $step);
        $idx = range(0, intdiv($t, $step) - $first);
        $out = [];
        foreach ($rows as $r) {
            $out[$r['name']][$r['host'] ?: '(no host)'][(int) $r['b'] - $first] = round((float) $r['v'], 3);
        }
        ksort($out);
        $times = array_map(fn($i) => ($first + $i) * $step, $idx);
        return array_map(fn($hosts) => ['times' => $times, 'series' => array_map(
            fn($s) => array_map(fn($i) => $s[$i] ?? null, $idx), array_slice($hosts, 0, self::MAX_SERIES, true))], $out);
    }

    public static function niceStep(int $seconds): int
    {
        foreach ([60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200] as $s) {
            if ($seconds / $s <= 120) {
                return $s;
            }
        }
        return 86400;
    }

    private function scope(Query $q, int $from, int $to): array
    {
        return ["client_id = ? AND ts BETWEEN ? AND ? AND ({$q->where})", [$this->sourceId, $from, $to, ...$q->params]];
    }

    private function rollupScope(Query $q, int $from, int $to): array
    {
        return ["client_id = ? AND bucket BETWEEN ? AND ? AND ({$q->where})",
            [$this->sourceId, intdiv($from, 60000) * 60, intdiv($to, 1000), ...$q->params]];
    }

    /** @return array{string[],array,bool} SQL, params, and whether the rollup table can be used */
    private function fields(array $names, bool $rollupSafe): array
    {
        $gen = new SqlGenerator();
        $sql = array_map($gen->field(...), $names);
        return [$sql, $gen->params, $rollupSafe && $gen->rollupSafe];
    }
}
