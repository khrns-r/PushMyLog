<?php
namespace PushMyLog\Query;

use PushMyLog\Level;
use QueryTranslator\Languages\Galach\Values\Node as N;
use QueryTranslator\Languages\Galach\Values\Token\Phrase;
use QueryTranslator\Languages\Galach\Values\Token\Word;
use QueryTranslator\Values\Node;

/**
 * Walks the parsed search and writes a WHERE clause.
 * Column names only come from this file. Everything typed by the user is a bound value.
 */
final class SqlGenerator
{
    private const COLUMNS = ['level' => 'level', 'host' => 'host', 'app' => 'app', 'message' => 'message', 'msg' => 'message'];
    private const MAX_TERMS = 40;

    public array $params = [];
    /** True while only level, host and app are used, so the rollup table can answer. */
    public bool $rollupSafe = true;
    private int $terms = 0;

    public function where(Node $node, string $domain = ''): string
    {
        return match (true) {
            $node instanceof N\Query => $this->join($node->nodes, $domain),
            $node instanceof N\Group => '(' . $this->join($node->nodes, $node->tokenLeft?->domain ?: $domain) . ')',
            $node instanceof N\LogicalAnd => '(' . $this->where($node->leftOperand, $domain) . ' AND ' . $this->where($node->rightOperand, $domain) . ')',
            $node instanceof N\LogicalOr => '(' . $this->where($node->leftOperand, $domain) . ' OR ' . $this->where($node->rightOperand, $domain) . ')',
            $node instanceof N\Mandatory => $this->where($node->operand, $domain),
            // COALESCE: a log that lacks the field does count as "not that value".
            $node instanceof N\LogicalNot, $node instanceof N\Prohibited => 'NOT COALESCE(' . $this->where($node->operand, $domain) . ', 0)',
            $node instanceof N\Term => $this->term($node, $domain),
            default => throw new QueryError('That search could not be understood.'),
        };
    }

    /** SQL for a field used in "count by" and friends. */
    public function field(string $name): string
    {
        $name = $name === 'msg' ? 'message' : $name;
        if (isset(self::COLUMNS[$name])) {
            $this->rollupSafe = $this->rollupSafe && $name !== 'message';
            return self::COLUMNS[$name];
        }
        if (!preg_match('/^(?:attrs\.)?([A-Za-z_][\w\-]*(?:\.[\w\-]+)*)$/', $name, $m)) {
            throw new QueryError("\"$name\" is not a valid field name.");
        }
        $this->rollupSafe = false;
        $path = $m[1];
        $nested = '$."' . str_replace('.', '"."', $path) . '"';
        if (!str_contains($path, '.')) {
            $this->params[] = $nested;
            return 'JSON_UNQUOTE(JSON_EXTRACT(attrs, ?))';
        }
        array_push($this->params, $nested, '$."' . $path . '"'); // {"a":{"b":1}} or {"a.b":1}
        return 'JSON_UNQUOTE(COALESCE(JSON_EXTRACT(attrs, ?), JSON_EXTRACT(attrs, ?)))';
    }

    private function join(array $nodes, string $domain): string
    {
        return $nodes ? implode(' AND ', array_map(fn($n) => $this->where($n, $domain), $nodes)) : '1=1';
    }

    private function term(N\Term $node, string $outer): string
    {
        if (++$this->terms > self::MAX_TERMS) {
            throw new QueryError('Use at most ' . self::MAX_TERMS . ' search terms.');
        }
        $t = $node->token;
        $phrase = $t instanceof Phrase;
        $domain = ($t instanceof Word || $phrase) ? ($t->domain ?: $outer) : $outer;
        $value = $phrase ? $t->phrase : ($t instanceof Word ? $t->word : $t->lexeme);

        if (!$phrase && str_starts_with($value, '//')) { // http://example.com is text, not a field
            [$domain, $value] = ['', $t->lexeme];
        }
        if ($domain === '') {
            $this->rollupSafe = false;
            return $this->like('message', '%' . $this->pattern($value, !$phrase) . '%');
        }
        if ($domain === 'level') {
            return $this->level($value);
        }

        $isColumn = isset(self::COLUMNS[$domain]);
        $mark = count($this->params);
        $sql = $this->field($domain);
        $used = array_slice($this->params, $mark);

        if (!$phrase && $value === '*') {
            return $isColumn ? "$sql <> ''" : "$sql IS NOT NULL";
        }
        if (!$phrase && !$isColumn && preg_match('/^(>=|<=|>|<)(-?\d+(?:\.\d+)?)$/', $value, $m)) {
            array_push($this->params, ...$used, ...[$m[2]]);
            return "($sql REGEXP '^-?[0-9]+([.][0-9]+)?$' AND CAST($sql AS DECIMAL(30,6)) $m[1] CAST(? AS DECIMAL(30,6)))";
        }
        if (preg_match('/^(>=|<=|>|<)/', $value) && !$phrase) {
            throw new QueryError("\"$domain:$value\" needs a number, such as $domain:>=500.");
        }
        if ($sql === 'message') {
            return $this->like($sql, '%' . $this->pattern($value, !$phrase) . '%');
        }
        if (!$phrase && str_contains($value, '*')) {
            return $this->like($sql, $this->pattern($value, true));
        }
        $this->params[] = $value;
        return "$sql = ?";
    }

    /** level:error, level:>=warning (at least that severe), level:err* is not supported. */
    private function level(string $value): string
    {
        preg_match('/^(>=|<=|>|<)?(.*)$/s', $value, $m);
        $n = Level::parse($m[2]);
        if ($n === null) {
            throw new QueryError("\"{$m[2]}\" is not a level. Use " . implode(', ', Level::NAMES) . '.');
        }
        // Severity numbers run the other way: 0 is the most severe.
        $op = ['>=' => '<=', '<=' => '>=', '>' => '<', '<' => '>'][$m[1]] ?? '=';
        $this->params[] = $n;
        return "level $op ?";
    }

    private function like(string $sql, string $pattern): string
    {
        $this->params[] = $pattern;
        return "$sql LIKE ? ESCAPE '!'";
    }

    private function pattern(string $value, bool $wildcards): string
    {
        $v = strtr($value, ['!' => '!!', '%' => '!%', '_' => '!_']);
        return $wildcards ? str_replace('*', '%', $v) : $v;
    }
}
