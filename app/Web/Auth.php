<?php
namespace PushMyLog\Web;

use PushMyLog\HttpError;
use PushMyLog\Store\Db;

/** Session login in two steps (password, then authenticator code), CSRF token and login throttling. */
final class Auth
{
    private const TRIES = 8;
    private const WINDOW = 900;
    private const ACCOUNT_TRIES = 20; // wrong codes per account, from all addresses together
    private const STEP_TWO = 900;     // seconds to finish the second step
    private const RECOVERY_CODES = 10;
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
        // Sessions from before 0.4.0 have no 'mfa' and must log in again.
        return ($_SESSION['mfa'] ?? false) === true ? $_SESSION['user'] ?? null : null;
    }

    /** The user whose password was right but who still has to pass the second step. */
    public function pending(): ?string
    {
        $p = $_SESSION['pending'] ?? null;
        return $p && $p['at'] > time() - self::STEP_TWO ? $p['name'] : null;
    }

    /** The secret to scan while linking an authenticator app, or null when a code is wanted. */
    public function newSecret(): ?string
    {
        return $this->pending() === null ? null : $_SESSION['pending']['secret'];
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

    /** Step one. True means the password was right, not that the user is logged in. */
    public function login(string $name, string $pass, string $ip): bool
    {
        if (!$this->checkPassword($name, $pass, $ip)) {
            return false;
        }
        $user = $this->db->all('SELECT name, totp_secret FROM users WHERE name = ?', [$name])[0];
        $this->begin($user['name'], $user['totp_secret'] === null); // the name as stored, not as typed
        return true;
    }

    /** Asks the logged-in user for the password once more. */
    public function confirm(string $pass, string $ip): bool
    {
        return $this->checkPassword((string) $this->user(), $pass, $ip);
    }

    /** Lets a logged-in user link another authenticator app. The old one works until the new one is confirmed. */
    public function relink(string $pass, string $ip): bool
    {
        $name = (string) $this->user();
        if (!$this->checkPassword($name, $pass, $ip)) {
            return false;
        }
        $this->begin($name, true);
        return true;
    }

    /** Goes to step two. $link means an authenticator app has to be linked first. */
    public function begin(string $name, bool $link): void
    {
        $this->renew(['pending' => [
            'name' => $name, 'at' => time(), 'secret' => $link ? Totp::secret() : null,
            'replaces' => $this->db->value('SELECT totp_secret FROM users WHERE name = ?', [$name]),
        ]]);
    }

    /**
     * Step two. Null means a wrong code. Otherwise the user is logged in, and the list
     * holds new recovery codes if an app was just linked.
     */
    public function secondStep(string $code, string $ip): ?array
    {
        $name = $this->pending() ?? throw new HttpError(403, 'This login has expired. Log in again.');
        $keys = [inet_pton($ip) ?: '', md5("mfa:$name", true)];
        $this->throttle($keys[0], self::TRIES);
        $this->throttle($keys[1], self::ACCOUNT_TRIES);
        $user = $this->db->all('SELECT id, totp_secret FROM users WHERE name = ?', [$name])[0]
            ?? throw new HttpError(403, 'This login has expired. Log in again.');
        $code = strtoupper(preg_replace('/[\s-]+/', '', $code));

        $secret = $this->newSecret();
        $step = Totp::match($secret ?? (string) $user['totp_secret'], $code);
        if ($secret !== null) {
            $codes = $step === null ? null : $this->link((int) $user['id'], $secret, $step);
        } else {
            $codes = $this->spend((int) $user['id'], $step, $code) ? [] : null;
        }
        if ($codes === null) {
            foreach ($keys as $key) {
                $this->fail($key);
            }
            return null;
        }
        $this->renew(['user' => $name, 'mfa' => true]);
        return $codes;
    }

    public function recoveryCodesLeft(): int
    {
        return (int) $this->db->value('SELECT COUNT(*) FROM recovery_codes r JOIN users u ON u.id = r.user_id WHERE u.name = ?', [$this->user()]);
    }

    /** Uses up an app code or a recovery code. Each works once, also when two requests race. */
    private function spend(int $id, ?int $step, string $code): bool
    {
        $done = $step !== null
            ? $this->db->run('UPDATE users SET totp_step = ? WHERE id = ? AND totp_step < ?', [$step, $id, $step])
            : $this->db->run('DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?', [$id, hash('sha256', $code, true)]);
        return $done->rowCount() === 1;
    }

    /** @return string[] new recovery codes. Only their hashes are stored. */
    private function link(int $id, string $secret, int $step): array
    {
        $codes = [];
        for ($i = 0; $i < self::RECOVERY_CODES; $i++) {
            $codes[] = implode('-', str_split(substr(Totp::secret(), 0, 16), 4)); // 80 random bits
        }
        $this->db->transaction(function () use ($id, $secret, $step, $codes) {
            $done = $this->db->run('UPDATE users SET totp_secret = ?, totp_step = ? WHERE id = ? AND totp_secret <=> ?',
                [$secret, $step, $id, $_SESSION['pending']['replaces']]);
            if ($done->rowCount() !== 1) { // another session linked an app meanwhile, and this one never proved it has that app
                throw new HttpError(403, 'An app was already linked in another window. Log in again.');
            }
            $this->db->run('DELETE FROM recovery_codes WHERE user_id = ?', [$id]);
            foreach ($codes as $c) {
                $this->db->run('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)', [$id, hash('sha256', str_replace('-', '', $c), true)]);
            }
        });
        return $codes;
    }

    private function checkPassword(string $name, string $pass, string $ip): bool
    {
        $ip = inet_pton($ip) ?: '';
        $this->throttle($ip, self::TRIES);
        $hash = $this->db->value('SELECT pass_hash FROM users WHERE name = ?', [$name]);
        if (!password_verify($pass, $hash ?? self::DUMMY) || $hash === null) { // same work for unknown names
            $this->fail($ip);
            return false;
        }
        return true;
    }

    private function throttle(string $key, int $max): void
    {
        $n = (int) $this->db->value('SELECT COUNT(*) FROM login_failures WHERE ip = ? AND at > ?', [$key, time() - self::WINDOW]);
        if ($n >= $max) {
            throw new HttpError(429, 'Too many failed logins. Try again in 15 minutes.', self::WINDOW);
        }
    }

    private function fail(string $key): void
    {
        $this->db->run('INSERT INTO login_failures (ip, at) VALUES (?, ?)', [$key, time()]);
    }

    /** A new session id and CSRF token whenever the rights of the session change. */
    private function renew(array $data): void
    {
        session_regenerate_id(true);
        $_SESSION = $data + ['csrf' => bin2hex(random_bytes(16))];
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

    /** For a lost phone without recovery codes: the next login links a new app. */
    public static function resetMfa(Db $db, string $name): void
    {
        $db->run('DELETE r FROM recovery_codes r JOIN users u ON u.id = r.user_id WHERE u.name = ?', [$name]);
        $db->run('UPDATE users SET totp_secret = NULL, totp_step = 0 WHERE name = ?', [$name]);
    }
}
