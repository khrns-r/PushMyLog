<?php
// Plain PHP tests, no framework:  DB_DSN=... DB_USER=... DB_PASS=... php tests/run.php
// WARNING: drops every PushMyLog table in that database. The name must end in _test.
error_reporting(E_ALL);
require __DIR__ . '/../vendor/autoload.php';
set_error_handler(function ($no, $msg, $file, $line) {
    if (!(error_reporting() & $no) || ($no === E_DEPRECATED && str_contains($file, '/vendor/'))) return true;
    throw new ErrorException($msg, 0, $no, $file, $line);
});

use PushMyLog\{HttpError, Level};
use PushMyLog\Ingest\{Decoder, IngestController, Normalizer};
use PushMyLog\Query\{Query, QueryError};
use PushMyLog\Store\{Sources, Db, LogReader, Schema};
use PushMyLog\Web\{Auth, Totp};

$config = PushMyLog\Config::normalize(require __DIR__ . '/../config.sample.php');
$config['db'] = ['dsn' => getenv('DB_DSN'), 'user' => getenv('DB_USER'), 'pass' => getenv('DB_PASS')];
$db = new Db($config['db']);
if (!str_ends_with((string) $db->value('SELECT DATABASE()'), '_test')) exit("Refusing to run: the database name must end in _test.\n");
foreach (['meta','recovery_codes','users','login_failures','clients','api_keys','usage_daily','logs','rollup','samples'] as $t) $db->pdo()->exec("DROP TABLE IF EXISTS $t");

$pass = 0; $fail = 0;
function ok(string $name, bool $cond, mixed $info = null): void {
    global $pass, $fail;
    $cond ? $pass++ : $fail++;
    if (!$cond) echo "FAIL  $name", $info === null ? '' : '  ' . json_encode($info), "\n";
}
function same(string $name, mixed $want, mixed $got): void { ok($name, $want === $got, ['want' => $want, 'got' => $got]); }
function throws(string $name, string $class, callable $fn, ?int $status = null): void {
    try { $fn(); ok($name, false, 'nothing thrown'); }
    catch (Throwable $e) { ok($name, $e instanceof $class && ($status === null || $e->status === $status), get_class($e) . ' ' . $e->getMessage()); }
}

// ---- schema and partitions
$schema = new Schema($db, $config);
$schema->install(); $schema->install();
$p = $schema->partitions();
ok('daily partitions exist', count($p) === 7 + 3 + 1, count($p));
ok('pmax is last', array_key_last($p) === 'pmax');
same('no warnings after install', [], $schema->warnings());
same('rotate twice adds nothing', count($p), (function () use ($schema) { $schema->rotate(); return count($schema->partitions()); })());

// ---- sources
$sources = new Sources($db);
$a = $sources->create('alpha', 'auto', 100000); $b = $sources->create('beta', 'auto', 100000);
$ka = $sources->addKey($a); $kb = $sources->addKey($b);
same('key finds its source', $a, (int) $sources->byKey($ka)['id']);
same('wrong key', null, $sources->byKey('pml_nope'));
ok('key is stored hashed', $db->value('SELECT COUNT(*) FROM api_keys WHERE key_hash = ?', [$ka]) == 0);

$ingest = new IngestController($db, $config);
$push = fn(string $key, string $body, string $source = 'generic', array $srv = [], array $q = []) =>
    $ingest->handle($source, $body, $srv + ['HTTP_X_API_KEY' => $key, 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => strlen($body)], $q);
$now = time(); $iso = fn(int $ago) => gmdate('Y-m-d\TH:i:s\Z', $now - $ago);
$from = ($now - 86400) * 1000; $to = ($now + 60) * 1000;
$find = function (string $q, ?int $client = null) use ($db, $a, $from, $to) {
    $r = (new LogReader($db, $client ?? $a))->rows(Query::parse($q), $from, $to)['rows'];
    $m = array_column($r, 'message'); sort($m); return $m;
};

// ---- formats
$ndjson = implode("\n", array_map('json_encode', [
    ['ts' => $iso(50), 'level' => 'error', 'host' => 'web-1', 'app' => 'nginx', 'message' => 'upstream timeout 100%', 'status' => 502, 'ip' => '10.0.0.1'],
    ['ts' => $iso(40), 'level' => 'info',  'host' => 'web-1', 'app' => 'nginx', 'message' => 'GET /ok', 'status' => 200, 'ip' => '10.0.0.2'],
    ['ts' => $iso(30), 'level' => 'warn',  'host' => 'web-2', 'app' => 'shop',  'message' => "it's slow_query", 'http' => ['ms' => 1500]],
    ['ts' => $iso(20), 'level' => 'crit',  'host' => 'web-2', 'app' => 'shop',  'message' => 'disk 100 full', 'user' => ['password' => 'hunter2', 'name' => 'Ani']],
]));
same('ndjson', ['accepted' => 4, 'stored' => 4, 'unparsed' => 0], $push($ka, $ndjson));
same('retry stores nothing', 0, $push($ka, $ndjson)['stored']);
same('retry leaves rollup alone', 4, (int) $db->value('SELECT SUM(n) FROM rollup WHERE client_id = ?', [$a]));
same('gzip', 0, $push($ka, gzencode($ndjson), 'vector', ['HTTP_CONTENT_ENCODING' => 'gzip'])['stored']);
same('gzip without header', 4, $push($ka, gzencode($ndjson))['accepted']);
same('host inflated it already', 4, $push($ka, $ndjson, 'generic', ['HTTP_CONTENT_ENCODING' => 'gzip'])['accepted']);
same('json array', 2, $push($kb, json_encode([['message' => 'b one', 'level' => 'error'], ['message' => 'b two']]))['stored']);
same('pretty single object', 1, $push($kb, json_encode(['message' => 'b pretty', 'level' => 3], JSON_PRETTY_PRINT))['stored']);
same('text lines', 3, $push($kb, "[error] one\nplain\nplain\n", 'generic', ['CONTENT_TYPE' => 'text/plain'], ['app' => 'cron', 'host' => 'vm'])['stored']);
same('bad line is kept', ['accepted' => 2, 'stored' => 2, 'unparsed' => 1], $push($kb, "{\"message\":\"good\"}\n{\"message\": brok"));
same('empty body', 0, $push($ka, "\n")['accepted']);
same('identical lines in a batch are kept', 3, $push($kb, str_repeat(json_encode(['ts' => $iso(5), 'message' => 'same']) . "\n", 3))['stored']);
same('event_id wins', 1, $push($kb, json_encode([['ts' => $iso(5), 'event_id' => 'x', 'message' => '1'], ['ts' => $iso(5), 'event_id' => 'x', 'message' => '2']]))['stored']);

// ---- rejections
throws('no key', HttpError::class, fn() => $push('', '{}'), 401);
throws('bad path', HttpError::class, fn() => $push($ka, '{}', '../config'), 404);
same('short path', 1, $push($kb, '{"message":"short path"}', '')['stored']);
throws('too big', HttpError::class, fn() => $push($ka, str_repeat('x', 2097153)), 413);
throws('PHP dropped the body', HttpError::class, fn() => $push($ka, '', 'generic', ['CONTENT_LENGTH' => 99]), 413);
throws('gzip bomb', HttpError::class, fn() => $push($ka, gzencode(str_repeat('0', 40_000_000))), 413);
throws('cut gzip', HttpError::class, fn() => $push($ka, substr(gzencode($ndjson), 0, 60)), 400);
throws('too many events', HttpError::class, fn() => $push($ka, str_repeat("{}\n", 5001)), 413);
$sources->update($b, 'auto', 1, true); throws('quota', HttpError::class, fn() => $push($kb, '{}'), 429);
$sources->update($b, 'auto', 100000, false); throws('paused source', HttpError::class, fn() => $push($kb, '{}'), 401);
$sources->update($b, 'auto', 100000, true);

// ---- search
same('field', ['upstream timeout 100%'], $find('level:error'));
same('and is implied', ['GET /ok'], $find('app:nginx level:info'));
same('or, group', ['disk 100 full', 'upstream timeout 100%'], $find('(level:error OR level:critical)'));
same('|| is or, not a pipe', ['disk 100 full', 'upstream timeout 100%'], $find('level:error || level:critical'));
same('field group', ['disk 100 full', 'upstream timeout 100%'], $find('level:(error OR critical)'));
same('level at least', ['disk 100 full', "it's slow_query", 'upstream timeout 100%'], $find('level:>=warning'));
same('level below', ['GET /ok'], $find('level:<warning'));
same('minus', ['disk 100 full', "it's slow_query"], $find('-app:nginx'));
same('minus includes logs without the field', ['GET /ok', 'disk 100 full', "it's slow_query"], $find('-status:502'));
same('not', ['GET /ok'], $find('app:nginx NOT level:error'));
same('attr', ['upstream timeout 100%'], $find('status:502'));
same('attrs. prefix', ['upstream timeout 100%'], $find('attrs.status:502'));
same('attr compare', ['upstream timeout 100%'], $find('status:>=500'));
same('nested compare', ["it's slow_query"], $find('http.ms:>1000'));
same('nested value', ['disk 100 full'], $find('user.name:Ani'));
same('compare is numeric', ['GET /ok', 'upstream timeout 100%'], $find('status:>99'));
same('exists', ['GET /ok', 'upstream timeout 100%'], $find('status:*'));
same('wildcard', ['disk 100 full', "it's slow_query"], $find('host:web* app:sh*p'));
same('text', ['upstream timeout 100%'], $find('timeout'));
same('phrase', ['disk 100 full'], $find('"100 full"'));
same('percent is literal', ['upstream timeout 100%'], $find('100%'));
same('underscore is literal', [], $find('slowXquery'));
same('quote is literal', ["it's slow_query"], $find("it's"));
same('ip', ['GET /ok'], $find('ip:10.0.0.2'));
same('time as text', [], $find('"12:30:00"'));
same('url is text', [], $find('http://a.b/c'));
same('password is masked', 0, (int) $db->value("SELECT COUNT(*) FROM logs WHERE attrs LIKE '%hunter2%'"));

// ---- injection and hostile input
$total = (int) $db->value('SELECT COUNT(*) FROM logs');
foreach (["' OR '1'='1", "x' OR 1=1 -- ", "host:' OR 1=1 --", "host:\"' OR ''='\"", 'attrs.a\' OR 1=1:x', 'status:>=1) OR (1=1', "host:x\\' OR 1=1 #",
          "' UNION SELECT name, pass_hash, 1, 1, 1, 1 FROM users --", "'; DROP TABLE logs; --", "message:!' ESCAPE '", 'a:b"c', "\0", "\xff\xfe", '"', '((((', 'AND', 'OR OR', '-', '--', '!', '+', '*', '%', '_', 'a.b.c.d:1',
          'level:"error"', 'client_id:2', 'host:* OR client_id:*'] as $q) {
    try { $n = count($find($q)); ok("hostile: $q", $n <= 4, $n); } catch (QueryError) { ok("hostile: $q", true); }
}
same('tables survived', $total, (int) $db->value('SELECT COUNT(*) FROM logs'));
foreach (["count by host; DROP TABLE logs", "count by (SELECT 1)", "count by host'", 'top 5 host;', 'timechart 5m by a b', 'delete', ''] as $p)
    throws("bad pipe: $p", QueryError::class, fn() => Query::parse("level:error | $p"));
foreach (['level:banana', 'status:>=abc', str_repeat('a ', 41), str_repeat('a', 1001)] as $q) throws("bad query: " . substr($q, 0, 20), QueryError::class, fn() => Query::parse($q));

// random soup must never cause a database error
mt_srand(7); $bits = ['level:', 'host:', 'a.b:', '"', '(', ')', ' ', '-', '+', '!', '|', '||', "'", '\\', '*', '%', '>=', '5', 'error', 'x', 'AND', 'OR', 'NOT', '#', '@', ',', "\n", 'é', '$', '[0]', '`'];
$crash = null;
for ($i = 0; $i < 3000 && !$crash; $i++) {
    $q = ''; for ($j = mt_rand(1, 14); $j; $j--) $q .= $bits[array_rand($bits)];
    try { $find($q); } catch (QueryError) {} catch (Throwable $e) { $crash = [$q, get_class($e), $e->getMessage()]; }
}
ok('3000 random queries, no crash', $crash === null, $crash);

// ---- tenant isolation
foreach (['', 'level:info OR level:error', 'b', '1 OR 1', '-x'] as $q)
    ok("alpha never sees beta: $q", !preg_grep('/^(b (one|two|pretty)|same|good|short path)$/', $find($q)), $find($q));
ok('beta sees its own', in_array('b one', $find('', $b), true));
$row = (new LogReader($db, $a))->rows(Query::parse(''), $from, $to)['rows'][0];
ok('one() works', (new LogReader($db, $a))->one((int) $row['ts'], $row['id']) !== null);
same('one() is scoped', null, (new LogReader($db, $b))->one((int) $row['ts'], $row['id']));

// ---- pipes, and rollup agrees with raw logs
$ra = new LogReader($db, $a);
same('count by', [[['web-1'], 2], [['web-2'], 2]], $ra->table(Query::parse('| count by host'), $from, $to));
same('count by attr', [[['200'], 1], [['502'], 1]], $ra->table(Query::parse('status:* | count by status'), $from, $to));
same('count by two', 4, count($ra->table(Query::parse('| count by app, level'), $from, $to)));
same('top', 1, count($ra->table(Query::parse('| top 1 app'), $from, $to)));
same('by nested', 'Ani', $ra->table(Query::parse('user.name:* | count by user.name'), $from, $to)[0][0][0]);
$sum = fn($s) => array_sum(array_map('array_sum', $s['series']));
same('series from rollup', 4, $sum($ra->series(Query::parse(''), $from, $to)));
same('series from raw', 1, $sum($ra->series(Query::parse('timeout'), $from, $to)));
same('series filtered', 1, $sum($ra->series(Query::parse('level:error'), $from, $to)));
$q = Query::parse('| timechart 10m by host'); $s = $ra->series($q, $from, $to, $q->by[0]);
same('timechart step', 600, $s['step']); same('timechart total', 4, $sum($s));
throws('too many points', QueryError::class, fn() => $ra->series(Query::parse('| timechart 1m'), $from - 86400000 * 5, $to));

// ---- paging
$many = ''; for ($i = 0; $i < 250; $i++) $many .= json_encode(['ts' => $now - 3600 + intdiv($i, 50), 'message' => "page $i"]) . "\n";
$push($ka, $many); $seen = []; $cur = null;
do { $r = $ra->rows(Query::parse('page'), $from, $to, $cur); foreach ($r['rows'] as $x) $seen[] = $x['message']; $l = end($r['rows']); $cur = [(int) $l['ts'], $l['id']]; } while ($r['more']);
same('paging returns each row once', [250, 250], [count($seen), count(array_unique($seen))]);

// ---- normalizer details
$nz = fn(array $r, string $src = 'generic', array $d = []) => (new Normalizer(['generic' => 'auto', 'fluentbit' => 'auto'][$src] ?? $src, $config, $d + ['host' => '', 'app' => ''], $now * 1000))->log($r);
foreach (['iso' => $iso(60), 'sec' => $now - 60, 'float' => $now - 60 + 0.0, 'ms' => ($now - 60) * 1000, 'us string' => (string) (($now - 60) * 1000000), 'ns' => ($now - 60) * 1000000000,
          'nginx' => gmdate('d/M/Y:H:i:s O', $now - 60), 'offset' => (new DateTime('@' . ($now - 60)))->setTimezone(new DateTimeZone('Asia/Jakarta'))->format(DATE_ATOM),
          'nanos' => gmdate('Y-m-d\TH:i:s', $now - 60) . '.000000000Z'] as $k => $v) same("time $k", ($now - 60) * 1000, $nz(['ts' => $v, 'message' => 'x'])['ts']);
same('far future is clamped', $now * 1000, $nz(['ts' => '2099-01-01', 'message' => 'x'])['ts']);
ok('original time is kept', str_contains($nz(['ts' => '1999-01-01', 'message' => 'x'])['attrs'], '1999-01-01'));
same('journald', [3, 'vm9', 'sshd', 'hi'], array_values(array_intersect_key($nz(['PRIORITY' => '3', 'SYSLOG_IDENTIFIER' => 'sshd', '_HOSTNAME' => 'vm9', 'MESSAGE' => 'hi']), array_flip(['level', 'app', 'host', 'message']))));
same('app from file', 'backup', $nz(['log' => 'x', 'file' => '/var/log/backup.log'], 'fluentbit')['app']);
same('k8s nested app', 'api', $nz(['log' => 'x', 'kubernetes' => ['container_name' => 'api']])['app']);
same('monolog', 3, $nz(['message' => 'x', 'level' => 400, 'level_name' => 'ERROR'])['level']);
same('guess level', 3, $nz(['message' => '2026/12/24 [error] 12#0: boom'])['level']);
same('no false guess', 6, $nz(['message' => 'user viewed the error page'])['level']);
same('no message', true, str_contains($nz(['a' => 1, 'b' => 2])['message'], '"a":1'));
same('bad utf8 host', 64, mb_strlen($nz(['message' => "\xff", 'host' => str_repeat('é', 200)])['host']));
ok('long message is cut', strlen($nz(['message' => str_repeat('é', 40000)])['message']) <= 32768);
ok('huge attrs is valid json', json_decode($nz(['message' => 'x', 'blob' => str_repeat('"', 90000)])['attrs']) !== null);
same('pino', Level::parse(50), 3); 

// ---- nginx, Apache and syslog lines
$jkt = new DateTimeZone('Asia/Jakarta'); $at = fn(string $f, ?DateTimeZone $z = null) => (new DateTime('@' . ($now - 60)))->setTimezone($z ?? $jkt)->format($f); $want = ($now - 60) * 1000;
$line = function (string $s, array $rec = [], string $src = 'generic', array $d = []) use ($nz) { $e = $nz(['message' => $s] + $rec, $src, $d); $e['attrs'] = json_decode($e['attrs'] ?? '[]', true); return $e; };
$is = function (string $name, array $e, array $want) { foreach ($want as $k => $v) same("$name $k", $v, $e[$k] ?? $e['attrs'][$k] ?? null); };
$t = $at('d/M/Y:H:i:s O');
$is('combined', $line("203.0.113.9 - ani [$t] \"GET /cart?id=1&token=s3cret HTTP/1.1\" 502 157 \"https://a.example/x\" \"Mozilla/5.0 (X11) \\\"q\\\"\"", [], 'nginx'),
    ['ts' => $want, 'level' => 3, 'app' => 'nginx', 'message' => 'GET /cart?id=1&token=*** 502', 'client_ip' => '203.0.113.9', 'user' => 'ani', 'method' => 'GET', 'status' => 502, 'bytes' => 157, 'protocol' => 'HTTP/1.1', 'referer' => 'https://a.example/x', 'user_agent' => 'Mozilla/5.0 (X11) \\"q\\"', 'format' => 'access']);
$is('common, ipv6', $line("2001:db8::7 - - [$t] \"POST /x HTTP/2.0\" 404 -", [], 'apache'), ['level' => 4, 'client_ip' => '2001:db8::7', 'bytes' => 0, 'app' => 'apache', 'user' => null]);
$is('vhost_combined', $line("shop.example:443 10.0.0.1 - - [$t] \"GET / HTTP/1.1\" 200 5 \"-\" \"curl/8\""), ['vhost' => 'shop.example:443', 'client_ip' => '10.0.0.1', 'level' => 6, 'referer' => null]);
$is('nginx main', $line("10.0.0.1 - - [$t] \"GET / HTTP/1.1\" 200 5 \"-\" \"curl/8\" \"198.51.100.4\""), ['forwarded_for' => '198.51.100.4']);
$is('request time', $line("10.0.0.1 - - [$t] \"GET / HTTP/1.1\" 200 5 \"-\" \"curl/8\" 0.734"), ['request_time' => 0.734]);
$is('tls junk', $line("10.0.0.1 - - [$t] \"\\x16\\x03\\x01\" 400 150 \"-\" \"-\""), ['status' => 400, 'request' => '\\x16\\x03\\x01', 'method' => null, 'level' => 4]);
$is('nginx error', $line($at('Y/m/d H:i:s') . ' [error] 12#12: *34 upstream timed out (110: Connection timed out) while connecting to upstream, client: 203.0.113.9, server: shop.example, request: "GET /cart HTTP/1.1", upstream: "http://127.0.0.1:9000/cart", host: "shop.example"', ['host' => 'web-1']),
    ['ts' => $want, 'level' => 3, 'app' => 'nginx', 'host' => 'web-1', 'message' => 'upstream timed out (110: Connection timed out) while connecting to upstream', 'client_ip' => '203.0.113.9', 'vhost' => 'shop.example', 'method' => 'GET', 'path' => '/cart', 'upstream' => 'http://127.0.0.1:9000/cart', 'http_host' => 'shop.example', 'connection' => 34]);
$is('nginx error, spoofed path', $line($at('Y/m/d H:i:s') . ' [error] 1#1: *2 open() "/www/a, client: 9.9.9.9, server: x" failed (2: No such file or directory), client: 203.0.113.9, server: _, request: "GET /a HTTP/1.1", host: "h"'), ['client_ip' => '203.0.113.9']);
$is('nginx notice', $line($at('Y/m/d H:i:s') . ' [notice] 1#1: signal process started'), ['level' => 5, 'message' => 'signal process started', 'pid' => 1]);
$is('apache error', $line('[' . $at('D M d H:i:s') . '.250000 ' . $at('Y') . '] [authz_core:error] [pid 77:tid 1234] [client 203.0.113.9:51000] AH01630: client denied by server configuration: /srv/x, referer: https://a.example/'),
    ['ts' => $want + 250, 'level' => 3, 'app' => 'apache', 'module' => 'authz_core', 'pid' => 77, 'client_ip' => '203.0.113.9', 'code' => 'AH01630', 'referer' => 'https://a.example/', 'message' => 'AH01630: client denied by server configuration: /srv/x']);
$is('apache ipv6 client', $line('[' . $at('D M d H:i:s Y') . '] [php:warn] [pid 7] [client 2001:db8::7:51000] PHP Warning:  x in /a.php on line 3'), ['client_ip' => '2001:db8::7', 'level' => 4, 'module' => 'php']);
$is('apache os error', $line('[' . $at('D M d H:i:s') . '.250000 ' . $at('Y') . '] [core:error] [pid 7:tid 8] (13)Permission denied: [client 127.0.0.1:48224] AH00035: access to /private/x denied'), ['client_ip' => '127.0.0.1', 'code' => 'AH00035', 'message' => '(13)Permission denied: AH00035: access to /private/x denied']);
$is('nginx in a syslog file', $line($at('M d H:i:s') . " web1 nginx: 10.0.0.1 - - [$t] \"GET / HTTP/1.1\" 200 5 \"-\" \"-\"", ['file' => '/var/log/messages']), ['host' => 'web1', 'app' => 'nginx', 'client_ip' => '10.0.0.1', 'user' => null]);
$is('apache trace', $line('[' . $at('D M d H:i:s Y') . '] [core:trace3] [pid 7] hi'), ['level' => 7, 'message' => 'hi']);
$is('rfc3164', $line('<38>' . $at('M') . ' ' . str_pad($at('j'), 2, ' ', STR_PAD_LEFT) . $at(' H:i:s') . ' vm9 sshd[812]: Failed password for root from 203.0.113.9 port 22 ssh2', ['host' => 'relay']),
    ['ts' => $want, 'level' => 6, 'host' => 'vm9', 'app' => 'sshd', 'pid' => 812, 'facility' => 'auth', 'message' => 'Failed password for root from 203.0.113.9 port 22 ssh2']);
$is('syslog file, no pri', $line($at('M d H:i:s') . ' vm9 CRON[5]: (root) CMD (run)', ['file' => '/var/log/syslog']), ['ts' => $want, 'app' => 'CRON', 'level' => 6, 'message' => '(root) CMD (run)']);
$is('syslog file, iso', $line($at('Y-m-d\TH:i:s') . '.123456+07:00 vm9 kernel: error: disk', []), ['ts' => $want + 123, 'app' => 'kernel', 'level' => 3]);
$is('router without host', $line('<134>' . $at('M d H:i:s') . ' dhcpd: lease 10.0.0.5'), ['app' => 'dhcpd', 'host' => '', 'facility' => 'local0', 'message' => 'lease 10.0.0.5']);
$is('rfc5424', $line('<165>1 ' . $at('Y-m-d\TH:i:sP') . ' fw1 app 99 ID47 [ex@32473 user="An\\"i" ip="10.0.0.1"][o x="1"] ' . "\xEF\xBB\xBF" . 'started'),
    ['ts' => $want, 'level' => 5, 'host' => 'fw1', 'app' => 'app', 'pid' => 99, 'msgid' => 'ID47', 'ex' => ['user' => 'An"i', 'ip' => '10.0.0.1'], 'facility' => 'local4', 'message' => 'started']);
$is('rfc5424 empty', $line('<14>1 - - - - - -'), ['ts' => $now * 1000, 'message' => '{"format":"syslog","facility":"user"}']);
$is('nginx over syslog', $line('<190>' . $at('M d H:i:s') . " web1 nginx: 203.0.113.9 - - [$t] \"GET /a HTTP/1.1\" 500 1 \"-\" \"-\""), ['host' => 'web1', 'app' => 'nginx', 'level' => 3, 'status' => 500, 'message' => 'GET /a 500', 'format' => 'access', 'facility' => 'local7']);
same('?tz=', $want, $line($at('Y/m/d H:i:s', new DateTimeZone('UTC')) . ' [error] 1#1: x', [], 'nginx', ['tz' => 'UTC'])['ts']);
same('bad ?tz= is ignored', $want, $line($at('Y/m/d H:i:s') . ' [error] 1#1: x', [], 'nginx', ['tz' => '../x'])['ts']);
$ny = (new Normalizer('syslog', $config, ['host' => '', 'app' => ''], gmmktime(1, 0, 0, 1, 2, 2027) * 1000))->log(['message' => 'Dec 31 23:59:00 vm9 a: b']);
same('new year', '2026-12-31 16:59', gmdate('Y-m-d H:i', intdiv($ny['ts'], 1000)));
$fields = ['fluent bit nginx' => ['remote' => '10.0.0.8', 'method' => 'GET', 'path' => '/a', 'code' => '503', 'size' => '9', 'agent' => 'curl', 'referer' => '-'],
    'apache parser' => ['host' => '10.0.0.8', 'user' => '-', 'method' => 'GET', 'path' => '/a', 'code' => '503', 'size' => '9', 'agent' => 'curl'],
    'vector parser' => ['client' => '10.0.0.8', 'request' => 'GET /a HTTP/1.1', 'status' => 503, 'size' => 9, 'agent' => 'curl'],
    'nginx json' => ['remote_addr' => '10.0.0.8', 'request_method' => 'GET', 'request_uri' => '/a', 'status' => '503', 'body_bytes_sent' => '9', 'http_user_agent' => 'curl']];
foreach ($fields as $k => $f) { $e = $nz($f); $e['attrs'] = json_decode($e['attrs'], true); $is($k, $e, ['message' => 'GET /a 503', 'level' => 3, 'client_ip' => '10.0.0.8', 'status' => 503, 'user_agent' => 'curl', 'host' => '']); }
foreach (['just text', '2026-12-24 job done: ok', 'GET / 200', '<999>Dec 24 07:00:00 h a: b', '[x] [y] z', 'Dec 24 07:00:00 no tag here', '1.2.3.4 - - [bad] "GET /" 200 1'] as $x) same("left alone: $x", $x, $line($x)['message']);
$slow = microtime(true); foreach ([str_repeat('"\\', 16000), str_repeat('[a b="c"]', 3600), '<14>1 - - - - - ' . str_repeat('[a b="\\', 4000), '1.1.1.1 - ' . str_repeat('a ', 16000), $at('Y/m/d H:i:s') . ' [error] 1#1: ' . str_repeat(', client: 1.1.1.1, server: a', 1100)] as $x) $line($x);
ok('hostile lines are fast', microtime(true) - $slow < 0.5, microtime(true) - $slow);

// ---- the type decides which parsers run
$acc = "10.0.0.1 - - [$t] \"GET / HTTP/1.1\" 200 5"; $ngx = $at('Y/m/d H:i:s') . ' [error] 1#1: boom'; $sys = $at('M d H:i:s') . ' h sshd[1]: hi';
$apa = '[' . $at('D M d H:i:s Y') . '] [core:error] [pid 7] oops';
foreach (['nginx' => [1, 1, 0, 0], 'apache' => [1, 0, 1, 0], 'syslog' => [0, 0, 0, 1], 'docker' => [1, 1, 1, 0], 'other' => [0, 0, 0, 0], 'auto' => [1, 1, 1, 1]] as $type => $hits)
    foreach ([$acc, $ngx, $apa, $sys] as $i => $l) { $f = $line($l, [], $type)['attrs']['format'] ?? null; same("$type reads format $i", (bool) $hits[$i], $f !== null && $f !== 'container'); }
same('other keeps fields', 'GET', $line('hi', ['method' => 'GET', 'path' => '/', 'status' => 200], 'other')['attrs']['method']);

// ---- Docker and Podman
$pod = array_map(fn($l) => $line($l, ['file' => '/var/lib/containers/storage/overlay-containers/' . str_repeat('ab12', 16) . '/userdata/ctr.log', 'host' => 'vm1'], 'docker'), file(__DIR__ . '/fixtures/podman-k8s-file.log')); // made by Podman 4.9
$podTs = (int) (new DateTime('2026-12-24T02:48:30.500Z'))->format('Uv');
$inRange = $podTs > ($now - 7 * 86400) * 1000 && $podTs < ($now + 86400) * 1000;
$is('podman access', $pod[0], ['message' => 'GET /shop?token=*** 503', 'level' => 3, 'status' => 503, 'stream' => 'stdout', 'container_id' => 'ab12ab12ab12', 'app' => 'ab12ab12ab12', 'host' => 'vm1', 'client_ip' => '10.0.0.9', 'user_agent' => 'curl/8']);
$is('podman json', $pod[1], ['message' => 'cache miss', 'level' => 4, 'user' => ['id' => 7], 'time' => null]);
$is('podman plain', $pod[2], ['message' => 'plain hello', 'level' => 6, 'format' => 'container']);
$is('podman nginx error', $pod[3], ['level' => 3, 'message' => 'connect() failed', 'stream' => 'stderr'] + ($inRange ? ['ts' => $podTs] : [])); // not shifted by the config time zone
$is('podman colours', $pod[4], ['level' => 3, 'message' => 'ERROR payment failed']);
$iso9 = gmdate('Y-m-d\TH:i:s', $now - 60) . '.123456789Z'; $file = ['log' => "[warn] slow\n", 'stream' => 'stderr', 'time' => $iso9]; $dk = ['ts' => $want + 123, 'level' => 4, 'message' => '[warn] slow', 'stream' => 'stderr'];
$is('docker json-file, as a record', (function () use ($nz, $file) { $e = $nz($file, 'docker'); $e['attrs'] = json_decode($e['attrs'], true); return $e; })(), $dk);
$is('docker json-file, tailed as text', $line(json_encode($file), ['timestamp' => $iso(0), 'file' => '/var/lib/docker/containers/' . str_repeat('c', 64) . '/' . str_repeat('c', 64) . '-json.log'], 'docker'), $dk + ['container_id' => 'cccccccccccc', 'ts_original' => null]);
$is('vector docker_logs', $line('GET ok', ['container_name' => 'web', 'container_id' => str_repeat('d', 64), 'image' => 'nginx:1', 'stream' => 'stdout', 'timestamp' => $iso9, 'host' => 'vm', 'label' => ['a' => 'b'], 'container_created_at' => $iso9], 'docker'), ['ts' => $want + 123, 'app' => 'web', 'container' => 'web', 'container_id' => 'dddddddddddd', 'image' => 'nginx:1', 'host' => 'vm', 'label' => null, 'container_created_at' => null]);
$is('fluentd docker driver', (function () use ($nz, $now) { $e = $nz(['log' => 'hi', 'container_name' => '/api', 'container_id' => str_repeat('e', 64), 'source' => 'stderr', 'time' => $now - 60], 'docker'); $e['attrs'] = json_decode($e['attrs'], true); return $e; })(), ['app' => 'api', 'stream' => 'stderr', 'ts' => $want, 'level' => 6]);
$is('journald', (function () use ($nz, $now) { $e = $nz(['MESSAGE' => 'started', 'PRIORITY' => '3', 'CONTAINER_NAME' => 'db', 'CONTAINER_ID_FULL' => str_repeat('f', 64), 'IMAGE_NAME' => 'pg', '_HOSTNAME' => 'vm3', '_PID' => '1', '__REALTIME_TIMESTAMP' => (string) (($now - 60) * 1000000)], 'docker'); $e['attrs'] = json_decode($e['attrs'], true); return $e; })(), ['app' => 'db', 'host' => 'vm3', 'level' => 6, 'ts' => $want, 'image' => 'pg', '_PID' => null, 'PRIORITY' => null]);
$is('compose', $line("web-1  | $iso9 ready", [], 'docker'), ['app' => 'web-1', 'message' => 'ready', 'ts' => $want + 123]);
$is('partial', $line("$iso9 stdout P half", [], 'docker'), ['partial' => true, 'message' => 'half']);
$is('not a container line', $line('a | b', [], 'docker'), ['message' => 'a | b']);

$is('compose, custom name', $line("web  | $iso9 ready", [], 'docker'), ['app' => 'web', 'message' => 'ready', 'ts' => $want + 123]);
$is('compose, coloured prefix', $line("\x1b[36mweb-1  |\x1b[0m {\"level\":\"error\",\"msg\":\"x\"}", [], 'docker'), ['app' => 'web-1', 'message' => 'x', 'level' => 3]);

// ---- guard: allow list against whole ranges
$overlaps = function (string $value, array $allow) { PushMyLog\Guard::run(['enabled' => false, 'allow_ips' => $allow]); return (new ReflectionMethod(PushMyLog\Guard::class, 'overlapsAllowed'))->invoke(null, $value); };
same('allowed address inside the /64', true, $overlaps('2001:4860:abcd:1::/64', ['2001:4860:abcd:1::2']));
same('another /64', false, $overlaps('2001:4860:abcd:2::/64', ['2001:4860:abcd:1::2']));
same('allowed IPv4 range', true, $overlaps('8.8.8.8', ['8.8.8.0/24'])); same('other IPv4', false, $overlaps('8.8.9.8', ['8.8.8.0/24']));

// ---- guard: logs to its own source
$gid = (int) $db->value("SELECT id FROM clients WHERE type = 'guard'"); $guardLog = new PushMyLog\Store\GuardLog($db, $config);
same('built in once, also after two installs', 1, (int) $db->value("SELECT COUNT(*) FROM clients WHERE type = 'guard'"));
same('listed last', ['pushmylog guard', true], (fn($s) => [$s['name'], $s['builtin']])(array_slice($sources->all(), -1)[0]));
same('nobody can choose its type', false, isset(PushMyLog\SourceType::options()['guard']));
$gdir = sys_get_temp_dir() . '/pml-guard-' . getmypid(); $seen = []; $was = $_SERVER;
$visit = function (array $server, array $guard = []) use (&$seen, $gdir, $was) {
    $_SERVER = $server + ['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'] + $was; $seen = [];
    PushMyLog\Guard::run($guard + ['data_dir' => $gdir, 'skip_params' => ['q']], function (array $e) use (&$seen) { $seen[] = $e; });
    return array_column($seen, 'ip', 'type');
};
same('a normal visit logs nothing', [], $visit([]));
same('a scanner is logged and banned', ['trap' => '198.51.100.7', 'BAN' => '198.51.100.7'], $visit(['REQUEST_URI' => "/wp-login.php?x=\xff"]));
same('stored', 2, $guardLog->store($seen)); same('the same again is not a duplicate', 2, $guardLog->store($seen));
same('found by field', 2, count($find('event:trap client_ip:198.51.100.7 path:"/wp-login.php" level:notice', $gid)));
same('bans are warnings', ['BAN 198.51.100.7 GET /wp-login.php trap 3600s'], array_values(array_unique($find('event:BAN level:warning app:guard', $gid))));
same('other sources do not see it', [], $find('event:BAN'));
$cf = ['REQUEST_URI' => '/.env', 'HTTP_CF_CONNECTING_IP' => '203.0.113.9'];
same('behind Cloudflare: the visitor', '203.0.113.9', $visit(['REMOTE_ADDR' => '172.64.0.1'] + $cf, ['behind_cf' => true])['BAN']);
same('the header alone is not trusted', '198.51.100.8', $visit(['REMOTE_ADDR' => '198.51.100.8'] + $cf, ['behind_cf' => true])['BAN']);
same('Cloudflare itself is never banned', true, isset($visit(['REMOTE_ADDR' => '172.64.0.2'] + $cf)['BAN_SKIPPED']));
same('allowed address', [], $visit($cf, ['allow_ips' => ['198.51.100.0/24']]));
$visit(['REQUEST_URI' => '/.git/config', 'REMOTE_ADDR' => '198.51.100.9']);
$sources->update($gid, 'guard', 20000, false); same('paused', 0, $guardLog->store($seen));
$sources->update($gid, 'guard', 4, true); same('over its daily limit', 0, $guardLog->store($seen));
$sources->update($gid, 'guard', 20000, true); same('works again', 2, $guardLog->store($seen));
$db->run("UPDATE clients SET type = 'other' WHERE id = ?", [$gid]); $schema->install();
same('name already taken', 'pushmylog guard 2', $db->value("SELECT name FROM clients WHERE type = 'guard'"));
$db->run("DELETE FROM clients WHERE type = 'guard'"); $db->run("UPDATE clients SET type = 'guard' WHERE id = ?", [$gid]);
PushMyLog\Guard::run(['enabled' => false]); $_SERVER = $was; array_map('unlink', glob("$gdir/*")); rmdir($gdir);

// ---- retention limit and old config files
foreach ([14 => 7, 7 => 7, 3 => 3, 0 => 1] as $in => $out) same("retention $in", $out, PushMyLog\Config::normalize(['retention_days' => $in])['retention_days']);
same('old config file', [7, ['q']], (fn($c) => [$c['retention_days'], $c['guard']['skip_params']])(PushMyLog\Config::normalize(['retention_days' => 14, 'rollup_days' => 365])));
same('CrowdSec is off by default', false, $config['guard']['crowdsec']); same('guard only logs by default', false, $config['guard']['enforce']);

// ---- metrics
same('metrics', 2, $push($ka, json_encode(['date' => $now - 60, 'host' => 'vm1', 'cpu_p' => 12.5, 'user_p' => 3, 'x' => 'text']), 'metrics')['stored']);
same('metrics filter', 1, $push($ka, json_encode(['date' => $now - 60, 'host' => 'vm1', 'Mem.used' => 5, 'Mem.free' => 6]), 'metrics', [], ['only' => 'Mem.used'])['stored']);
same('metrics read', ['Mem.used', 'cpu_p', 'user_p'], array_keys($ra->metrics($from, $to)));
same('metrics are scoped', [], (new LogReader($db, $b))->metrics($from, $to));

// ---- deleting a source
$c = $sources->create('gamma', 'auto', 100000); $kc = $sources->addKey($c);
$push($kc, $many); $push($kc, json_encode(['date' => $now - 60, 'cpu' => 1]), 'metrics');
$left = fn(int $id) => array_map(fn($t) => (int) $db->value("SELECT COUNT(*) FROM $t WHERE client_id = ?", [$id]), ['k' => 'api_keys', 'l' => 'logs', 'r' => 'rollup', 's' => 'samples', 'u' => 'usage_daily']);
$others = [$left($a), $left($b)]; $names = fn() => array_column($sources->all(), 'name');
ok('gamma has data in every table', min($left($c)) > 0, $left($c));
same('no time left: not finished', false, $sources->delete($c, -1));
same('marked as deleting', [false, true], array_values(array_intersect_key(array_column($sources->all(), null, 'id')[$c], ['active' => 1, 'deleting' => 1])));
throws('refuses logs while deleting', HttpError::class, fn() => $push($kc, '{}'), 401);
$sources->update($c, 'auto', 5, true); $sources->addKey($c);
same('cannot be revived', [true, 0], [array_column($sources->all(), null, 'id')[$c]['deleting'], $left($c)['k']]);
throws('a write that already passed the key check', HttpError::class, fn() => (new PushMyLog\Store\LogWriter($db, $c))->storeSamples([['ts' => $now, 'host' => '', 'name' => 'x', 'value' => 1.0]], 1), 401);
$schema->rotate(); // cron finishes the job
same('nothing left', 0, array_sum($left($c))); ok('source row gone', !in_array('gamma', $names(), true));
same('other sources untouched', $others, [$left($a), $left($b)]);
same('name can be used again', true, $sources->create('gamma', 'auto', 1) !== $c);
same('deletes in one go', true, $sources->delete((int) $db->value("SELECT id FROM clients WHERE name = 'gamma'"), 15));
ok('ZeroVer', (bool) preg_match('/^0\.\d+\.\d+$/', PushMyLog\VERSION)); ok('changelog has this version', str_contains(file_get_contents(__DIR__ . '/../CHANGELOG.md'), '## ' . PushMyLog\VERSION . ' - '));

// ---- two-step login
$rfc = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // RFC 6238 test secret, last 6 digits of the published codes
foreach ([59 => '287082', 1111111109 => '081804', 1234567890 => '005924', 20000000000 => '353130'] as $t => $want6) same("RFC 6238 at $t", $want6, Totp::code($rfc, intdiv($t, 30)));
same('one step late', 1, Totp::match($rfc, '287082', 89)); same('two steps late', null, Totp::match($rfc, '287082', 120)); same('empty code', null, Totp::match($rfc, ''));
ok('secrets', preg_match('/^[A-Z2-7]{32}$/', Totp::secret()) && Totp::secret() !== Totp::secret());
ini_set('session.use_cookies', '0'); ini_set('session.cache_limiter', ''); session_save_path(sys_get_temp_dir()); @session_start();
$auth = new Auth($db, false); $ip = '198.51.100.7'; $pw = 'correct horse'; Auth::setPassword($db, 'ani', $pw);
$fresh = function () use ($db) { $_SESSION = ['csrf' => 'x']; $db->run('DELETE FROM login_failures'); };
$codeFor = fn(string $s, int $add = 0) => Totp::code($s, intdiv(time(), 30) + $add);
$fresh(); same('wrong password', [false, null], [$auth->login('ani', 'nope', $ip), $auth->pending()]);
same('password alone does not log in', [true, null, 'ani'], [$auth->login('ani', $pw, $ip), $auth->user(), $auth->pending()]);
$s1 = $auth->newSecret(); same('wrong code while linking', [null, null], [$auth->secondStep('000000x', $ip), $auth->user()]);
same('nothing saved before the code is right', null, $db->value("SELECT totp_secret FROM users WHERE name = 'ani'"));
$parallel = $_SESSION; $rc = $auth->secondStep($codeFor($s1), $ip);
same('linking logs in and gives codes', ['ani', null, 10, 10], [$auth->user(), $auth->pending(), count(array_unique($rc)), $auth->recoveryCodesLeft()]);
$_SESSION = $parallel; throws('a second window cannot replace the app', HttpError::class, fn() => $auth->secondStep($codeFor($s1), $ip), 403);
$fresh(); $auth->login('ani', $pw, $ip); same('no secret shown once linked', null, $auth->newSecret());
same('a code works once', null, $auth->secondStep($codeFor($s1), $ip));
$db->run('UPDATE users SET totp_step = 0'); same('app code logs in', [[], 'ani'], [$auth->secondStep(' ' . substr_replace($codeFor($s1), ' ', 3, 0), $ip), $auth->user()]);
$fresh(); $auth->login('ANI', $pw, $ip); same('recovery code logs in', [[], 'ani', 9], [$auth->secondStep(strtolower($rc[0]), $ip), $auth->user(), $auth->recoveryCodesLeft()]);
$fresh(); $auth->login('ani', $pw, $ip); same('but only once', null, $auth->secondStep($rc[0], $ip));
$_SESSION['pending']['at'] -= 901; same('step two expires', null, $auth->pending()); throws('expired', HttpError::class, fn() => $auth->secondStep($rc[1], $ip), 403);
$fresh(); throws('no step two without step one', HttpError::class, fn() => $auth->secondStep($rc[1], $ip), 403);
$_SESSION = ['csrf' => 'x', 'user' => 'ani']; same('sessions from before 0.4.0 are not logged in', null, $auth->user());
$fresh(); $auth->login('ani', $pw, $ip); for ($i = 0; $i < 8; $i++) $auth->secondStep('bad', $ip);
throws('too many wrong codes', HttpError::class, fn() => $auth->secondStep($rc[1], $ip), 429);
$fresh(); $auth->login('ani', $pw, $ip); for ($i = 0; $i < 20; $i++) $auth->secondStep('bad', "198.51.100.$i");
throws('also from many addresses', HttpError::class, fn() => $auth->secondStep($rc[1], '203.0.113.1'), 429);
$fresh(); $auth->login('ani', $pw, $ip); $auth->secondStep($rc[1], $ip);
same('relinking needs the password', [false, 'ani'], [$auth->relink('nope', $ip), $auth->user()]);
$auth->relink($pw, $ip); $s2 = $auth->newSecret(); same('the old app stays until the new one works', $s1, $db->value("SELECT totp_secret FROM users WHERE name = 'ani'"));
$rc2 = $auth->secondStep($codeFor($s2), $ip); same('relinked', [$s2, 10, 0], [$db->value("SELECT totp_secret FROM users WHERE name = 'ani'"), $auth->recoveryCodesLeft(), count(array_intersect($rc, $rc2))]);
Auth::resetMfa($db, 'ani'); $fresh(); $auth->login('ani', $pw, $ip); ok('after a reset, login links a new app', $auth->newSecret() !== null && $auth->user() === null);
session_write_close();

// ---- upgrade from 0.2.0, whose table had no type
$db->pdo()->exec('ALTER TABLE clients DROP COLUMN type'); $db->pdo()->exec('ALTER TABLE users DROP COLUMN totp_secret, DROP COLUMN totp_step'); $db->pdo()->exec('DROP TABLE recovery_codes'); $db->run("DELETE FROM meta WHERE k = 'schema'");
throws('ingest asks for a retry while upgrading', HttpError::class, fn() => $push($ka, '{"message":"up"}'), 503);
same('then works', 1, $push($ka, '{"message":"up"}')['stored']);
same('login columns are back', [null], $db->all('SELECT totp_secret FROM users')[0] ? [$db->value('SELECT totp_secret FROM users')] : []); same('old sources keep detecting', 'auto', $sources->byKey($ka)['type']);
$db->meta('last_rotate', (string) ($now - 86400)); $db->meta('rotate_error', 'old problem'); $schema->rotateIfDue();
same('a good cleanup clears the error', '', $db->meta('rotate_error'));
$other = new Db($config['db']); $other->value("SELECT GET_LOCK(?, 0)", [substr('pml_rotate_' . md5((string) $db->value('SELECT DATABASE()')), 0, 60)]);
same('only one cleanup at a time', ['another cleanup is running'], $schema->rotate(null, 10, 0)); unset($other);
same('daily cleanup runs by itself', gmdate('Ymd'), gmdate('Ymd', (int) $db->meta('last_rotate')));

$raw = new LogReader($db, $a); $old = $nz(['ts' => $now - 7 * 86400 + 60, 'message' => 'edge']); (new PushMyLog\Store\LogWriter($db, $a))->store([$old], 1); $schema->rotate($now + 86400);
same('nothing older than 7 days', 0, (int) $db->value('SELECT COUNT(*) FROM logs WHERE ts < ?', [($now - 6 * 86400) * 1000]));

// ---- rotation really removes old data, and survives a stopped cron
$before = (int) $db->value('SELECT COUNT(*) FROM logs');
$schema->rotate($now + 5 * 86400);
same('nothing dropped too early', $before, (int) $db->value('SELECT COUNT(*) FROM logs'));
$schema->rotate($now + 40 * 86400);
same('old logs dropped', 0, (int) $db->value('SELECT COUNT(*) FROM logs'));
ok('partition count is stable', count($schema->partitions()) === 11, count($schema->partitions()));
same('volume counts and samples go too', [0, 0], [(int) $db->value('SELECT COUNT(*) FROM rollup'), (int) $db->value('SELECT COUNT(*) FROM samples')]);
// host without partitions
$db->pdo()->exec('ALTER TABLE logs REMOVE PARTITIONING');
$push($ka, $ndjson); $schema->rotate($now + 40 * 86400);
same('fallback delete', 0, (int) $db->value('SELECT COUNT(*) FROM logs'));
ok('fallback warns', count($schema->warnings()) === 1, $schema->warnings());

// ---- compressed logs, and the upgrade from 0.4.0
$options = fn() => strtolower((string) $db->value("SELECT CREATE_OPTIONS FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'logs'"));
$schema->install(); ok('logs are compressed', str_contains($options(), 'row_format=compressed') && str_contains($options(), 'key_block_size=4'), $options());
$db->pdo()->exec('ALTER TABLE logs ROW_FORMAT=DYNAMIC KEY_BLOCK_SIZE=0'); $db->meta('schema', '3');
$big = ['message' => bin2hex(random_bytes(16000)), 'x' => base64_encode(random_bytes(40000)), 'host' => str_repeat('é', 64), 'app' => str_repeat('é', 64)];
$push($ka, $ndjson); $push($ka, json_encode($big)); $n = (int) $db->value('SELECT COUNT(*) FROM logs'); $schema->maintain();
ok('0.4.0 table gets compressed', str_contains($options(), 'compressed'), $options()); same('and keeps its logs', $n, (int) $db->value('SELECT COUNT(*) FROM logs'));
same('a big log still fits', 1, $push($ka, json_encode(['message' => 'big'] + $big))['stored']);

// ---- very deep logs do not block the batch
$deep = fn(int $n) => str_repeat('{"a":', $n) . '{"password":"hunter2"}' . str_repeat('}', $n);
foreach ([15, 25, 31, 100, 400] as $n) same("$n levels", 2, $push($ka, '[{"message":"next to ' . $n . '"},{"message":"deep ' . $n . '","x":' . $deep($n) . '}]')['stored']);
same('deep secrets are masked', 0, (int) $db->value("SELECT COUNT(*) FROM logs WHERE attrs LIKE '%hunter2%'"));

// ---- size limit
$day = intdiv(time(), 86400) * 86400; $small = new Schema($db, ['max_db_mb' => 3] + $config); $w = new PushMyLog\Store\LogWriter($db, $a);
$days = fn() => array_map(fn($r) => (int) $r['d'], $db->all('SELECT DISTINCT FLOOR(ts / 86400000) - ? d FROM logs ORDER BY d', [$day / 86400]));
$fill = function () use ($db, $w, $day) {
    $db->run('DELETE FROM logs'); $db->run('DELETE FROM rollup');
    foreach ([-3, -2, -1, 0] as $d) $w->store(array_map(fn($i) => ['ts' => ($day + $d * 86400) * 1000 + $i, 'event_id' => random_bytes(16), 'received_at' => 1, 'level' => 6, 'host' => 'h', 'app' => 'a',
        'message' => bin2hex(random_bytes(2000)), 'attrs' => null], range(0, 399)), 1);
    $db->all('ANALYZE TABLE logs');
};
foreach (['with partitions', 'without partitions'] as $how) {
    $how === 'with partitions' ? $schema->install() : $db->pdo()->exec('ALTER TABLE logs REMOVE PARTITIONING');
    $fill(); $schema->cap(); same("under the limit, nothing goes $how", [-3, -2, -1, 0], $days());
    $limit = (int) ceil($schema->size() / 1048576) - 1; $schema2 = new Schema($db, ['max_db_mb' => $limit] + $config); $schema2->cap(); $db->all('ANALYZE TABLE logs');
    ok("oldest day goes first $how", $days()[0] > -3 && in_array(0, $days(), true), $days());
    same("counts go with it $how", $days()[0], intdiv((int) $db->value('SELECT MIN(bucket) FROM rollup'), 86400) - intdiv($day, 86400));
    ok("and says so $how", str_contains(implode($schema2->warnings()), 'deleted early')); same("not full $how", false, $schema2->full());
}
$schema->install(); $fill(); $tiny = new Schema($db, ['max_db_mb' => 1] + $config); $tiny->cap();
same('today is never deleted', [0], $days()); same('so it is full', true, $tiny->full());
throws('and refuses logs', HttpError::class, fn() => $push($ka, '{"message":"no room"}'), 429);
$db->meta('cap_checked', '0'); (new Schema($db, ['max_db_mb' => 0] + $config))->maintain(); same('no limit: accepts again', 1, $push($ka, '{"message":"room"}')['stored']);

// ---- login backup into a rebuilt database
$sk = 'a-long-setup-key-123'; $bk = new PushMyLog\Store\LoginBackup($db, $sk);
@session_start(); $fresh(); $auth->login('ani', $pw, $ip); $s3 = $auth->newSecret(); $rc3 = $auth->secondStep($codeFor($s3), $ip);
$dump = fn() => [$db->all('SELECT name, pass_hash, totp_secret, totp_step FROM users ORDER BY name'), $db->all('SELECT u.name, HEX(code_hash) h FROM recovery_codes r JOIN users u ON u.id = r.user_id ORDER BY name, h')];
$was = $dump(); $file = $bk->export();
ok('nothing readable in it', !str_contains(base64_decode(substr($file, 19)), $s3) && !str_contains($file, 'ani"'));
foreach (['users', 'recovery_codes', 'meta'] as $t) $db->pdo()->exec("DROP TABLE $t");
$schema->install(); Auth::setPassword($db, 'zed', 'something else');
throws('wrong setup key', HttpError::class, fn() => (new PushMyLog\Store\LoginBackup($db, 'another-setup-key-1'))->import($file), 422);
throws('short setup key', HttpError::class, fn() => (new PushMyLog\Store\LoginBackup($db, 'short'))->export(), 422);
throws('changed file', HttpError::class, fn() => $bk->import(substr_replace($file, $file[60] === 'A' ? 'B' : 'A', 60, 1)), 422); throws('other file', HttpError::class, fn() => $bk->import('hello'), 422);
$db->run('DELETE FROM users'); same('restores', ['ani'], $bk->import(str_replace("\n", "\r\n", $file))); same('everything is back', $was, $dump());
same('twice is fine', ['ani'], $bk->import($file)); same('still the same', $was, $dump());
$fresh(); $auth->login('ani', $pw, $ip); same('same password and app, no new setup', [null, null], [$auth->newSecret(), $auth->user()]);
$db->run('UPDATE users SET totp_step = 0'); same('app code works', [[], 'ani'], [$auth->secondStep($codeFor($s3), $ip), $auth->user()]);
$fresh(); $auth->login('ani', $pw, $ip); same('recovery code works', [], $auth->secondStep($rc3[0], $ip)); session_write_close();

// ---- every template compiles
$latte = new Latte\Engine();
foreach (glob(__DIR__ . '/../views/*/*.latte') as $f) { $err = ''; try { $latte->compile($f); } catch (Throwable $e) { $err = $e->getMessage(); } same('template ' . basename($f), '', $err); }

echo "$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
