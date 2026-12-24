<?php
namespace PushMyLog\Store;

use PushMyLog\HttpError;

/**
 * Moves the admin logins (password hash, linked app, recovery codes) to a new database.
 * The file is encrypted with setup_key from config.php, so it is useless without that file.
 */
final class LoginBackup
{
    private const HEAD = 'PushMyLog logins 1';
    private const CIPHER = 'aes-256-gcm';

    public function __construct(private readonly Db $db, private readonly string $setupKey)
    {
    }

    public function export(): string
    {
        $key = $this->key();
        $users = $this->db->all('SELECT id, name, pass_hash, totp_secret, totp_step FROM users ORDER BY id');
        if (!$users) {
            throw new HttpError(422, 'There are no logins to back up.');
        }
        foreach ($users as &$u) {
            $u['recovery'] = array_column($this->db->all('SELECT HEX(code_hash) h FROM recovery_codes WHERE user_id = ?', [$u['id']]), 'h');
            unset($u['id']);
        }
        $iv = random_bytes(12);
        $data = openssl_encrypt(json_encode($users, JSON_THROW_ON_ERROR), self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, self::HEAD);
        return self::HEAD . "\n" . chunk_split(base64_encode($iv . $tag . $data), 76, "\n");
    }

    /**
     * Adds the logins in the file. A login with the same name is replaced.
     *
     * @return string[] the user names
     */
    public function import(string $file): array
    {
        $key = $this->key();
        [$head, $body] = explode("\n", str_replace("\r", '', trim($file)), 2) + [1 => ''];
        $raw = base64_decode(str_replace("\n", '', $body), true);
        if ($head !== self::HEAD || $raw === false || strlen($raw) < 29) {
            throw new HttpError(422, 'That is not a PushMyLog login backup.');
        }
        $json = openssl_decrypt(substr($raw, 28), self::CIPHER, $key, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16), self::HEAD);
        if ($json === false) {
            throw new HttpError(422, 'The backup is damaged, or it was made with another setup_key.');
        }
        $users = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
        $this->db->transaction(function () use ($users) {
            foreach ($users as $u) {
                $this->db->run('INSERT INTO users (name, pass_hash, totp_secret, totp_step) VALUES (?, ?, ?, ?)
                    ON DUPLICATE KEY UPDATE pass_hash = VALUES(pass_hash), totp_secret = VALUES(totp_secret), totp_step = VALUES(totp_step)',
                    [$u['name'], $u['pass_hash'], $u['totp_secret'], $u['totp_step']]);
                $id = $this->db->value('SELECT id FROM users WHERE name = ?', [$u['name']]);
                $this->db->run('DELETE FROM recovery_codes WHERE user_id = ?', [$id]);
                foreach ($u['recovery'] as $hash) {
                    $this->db->run('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)', [$id, hex2bin($hash)]);
                }
            }
        });
        return array_column($users, 'name');
    }

    private function key(): string
    {
        if (!function_exists('openssl_encrypt')) {
            throw new HttpError(500, 'Login backups need the openssl extension of PHP.');
        }
        if (strlen($this->setupKey) < 16) {
            throw new HttpError(422, 'Login backups are encrypted with setup_key. Set one of at least 16 characters in config.php and keep it.');
        }
        return hash_hkdf('sha256', $this->setupKey, 32, self::HEAD);
    }
}
