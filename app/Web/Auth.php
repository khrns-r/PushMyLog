<?php
namespace PushMyLog\Web;

use PushMyLog\HttpError;
use PushMyLog\Store\Db;

/** Session login, CSRF token and login throttling. */
final class Auth
{
    private const TRIES = 8;
    private const WINDOW = 900;
    private const DUMMY = '$2y$10$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG';

    public function __construct(private readonly Db $db, private readonly bool $secure)
    {
    }

    public function start(): void
    {
        $dir = dirname(__DIR__, 2) . '/storage/sessions';
        is_dir($dir) || @mkdir($dir, 0700, true);
        session_save_path($dir);
        session_name('pml');
        session_start([
            'use_strict_mode' => true, 'use_only_cookies' => true, 'gc_maxlifetime' => 28800,
            'cookie_httponly' => true, 'cookie_samesite' => 'Lax', 'cookie_secure' => $this->secure, 'cookie_path' => '/',
        ]);
        $_SESSION['csrf'] ??= bin2hex(random_bytes(16));
    }

    public function user(): ?string
    {
        return $_SESSION['user'] ?? null;
    }

    public function csrf(): string
    {
        return $_SESSION['csrf'];
    }

    public function checkCsrf(mixed $token): void
    {
        if (!is_string($token) || !hash_equals($_SESSION['csrf'], $token)) {
            throw new HttpError(403, 'This form has expired. Go back, reload the page and try again.');
        }
    }

    public function login(string $name, string $pass, string $ip): bool
    {
        $ip = inet_pton($ip) ?: '';
        $n = (int) $this->db->value('SELECT COUNT(*) FROM login_failures WHERE ip = ? AND at > ?', [$ip, time() - self::WINDOW]);
        if ($n >= self::TRIES) {
            throw new HttpError(429, 'Too many failed logins. Try again in 15 minutes.', self::WINDOW);
        }
        $hash = $this->db->value('SELECT pass_hash FROM users WHERE name = ?', [$name]);
        if (!password_verify($pass, $hash ?? self::DUMMY) || $hash === null) { // same work for unknown names
            $this->db->run('INSERT INTO login_failures (ip, at) VALUES (?, ?)', [$ip, time()]);
            return false;
        }
        session_regenerate_id(true);
        $_SESSION['user'] = $name;
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
        return true;
    }

    public function logout(): void
    {
        $_SESSION = [];
        session_regenerate_id(true);
    }

    public static function setPassword(Db $db, string $name, string $pass): void
    {
        if (!preg_match('/^[\w.@-]{1,64}$/', $name)) {
            throw new HttpError(422, 'Use letters, digits and . _ - @ in the user name.');
        }
        if (strlen($pass) < 10) {
            throw new HttpError(422, 'Use a password of at least 10 characters.');
        }
        $db->run('INSERT INTO users (name, pass_hash) VALUES (?, ?) ON DUPLICATE KEY UPDATE pass_hash = VALUES(pass_hash)',
            [$name, password_hash($pass, PASSWORD_DEFAULT)]);
    }
}
