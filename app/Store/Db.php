<?php
namespace PushMyLog\Store;

use PDO;
use PDOStatement;

final class Db
{
    private ?PDO $pdo = null;
    private bool $maria = false;

    public function __construct(private readonly array $config)
    {
    }

    public function pdo(): PDO
    {
        if ($this->pdo === null) {
            $this->pdo = new PDO($this->config['dsn'], $this->config['user'], $this->config['pass'], [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_TIMEOUT => 5,
            ]);
            $this->pdo->exec("SET time_zone = '+00:00', SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION'");
            $this->maria = str_contains((string) $this->pdo->query('SELECT VERSION()')->fetchColumn(), 'MariaDB');
        }
        return $this->pdo;
    }

    public function run(string $sql, array $params = []): PDOStatement
    {
        $st = $this->pdo()->prepare($sql);
        $st->execute($params);
        return $st;
    }

    public function all(string $sql, array $params = []): array
    {
        return $this->run($sql, $params)->fetchAll();
    }

    public function value(string $sql, array $params = []): mixed
    {
        $v = $this->run($sql, $params)->fetchColumn();
        return $v === false ? null : $v;
    }

    public function transaction(callable $fn): mixed
    {
        $pdo = $this->pdo();
        $pdo->beginTransaction();
        try {
            $out = $fn();
            $pdo->commit();
            return $out;
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }

    /** Stops slow SELECTs on the server instead of tying up a PHP worker. */
    public function limitQueries(int $seconds): void
    {
        $this->pdo()->exec($this->maria
            ? "SET SESSION max_statement_time = $seconds"
            : 'SET SESSION max_execution_time = ' . $seconds * 1000);
    }

    /** MySQL 8 shows table sizes that are up to a day old unless told otherwise. MariaDB has no such cache. */
    public function freshSizes(): void
    {
        $this->pdo();
        if (!$this->maria) {
            $this->pdo()->exec('SET SESSION information_schema_stats_expiry = 0');
        }
    }

    public static function isTimeout(\Throwable $e): bool
    {
        return $e instanceof \PDOException && in_array($e->errorInfo[1] ?? 0, [1969, 3024], true);
    }

    public function meta(string $k, ?string $set = null): ?string
    {
        if ($set !== null) {
            $this->run('REPLACE INTO meta (k, v) VALUES (?, ?)', [$k, $set]);
            return $set;
        }
        return $this->value('SELECT v FROM meta WHERE k = ?', [$k]);
    }
}
