<?php
namespace PushMyLog\Web;

/** Codes from an authenticator app: RFC 6238 with the settings every app supports (SHA-1, 6 digits, 30 seconds). */
final class Totp
{
    private const STEP = 30;
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /** 160 random bits as 32 base32 characters. */
    public static function secret(): string
    {
        $out = '';
        foreach (str_split(random_bytes(32)) as $byte) {
            $out .= self::ALPHABET[ord($byte) & 31];
        }
        return $out;
    }

    public static function code(string $secret, int $step): string
    {
        $bits = '';
        foreach (str_split($secret) as $c) {
            $bits .= sprintf('%05b', strpos(self::ALPHABET, $c));
        }
        $key = implode('', array_map(fn($b) => chr(bindec($b)), str_split(substr($bits, 0, intdiv(strlen($bits), 8) * 8), 8)));
        $hash = hash_hmac('sha1', pack('J', $step), $key, true);
        $n = unpack('N', $hash, ord($hash[19]) & 15)[1] & 0x7FFFFFFF;
        return sprintf('%06d', $n % 1_000_000);
    }

    /** @return ?int the time step the code belongs to. One step either way allows for clocks that differ a little. */
    public static function match(string $secret, string $code, ?int $now = null): ?int
    {
        $step = intdiv($now ?? time(), self::STEP);
        foreach ([$step, $step - 1, $step + 1] as $s) {
            if (hash_equals(self::code($secret, $s), $code)) {
                return $s;
            }
        }
        return null;
    }

    /** What the QR code holds. */
    public static function uri(string $secret, string $user, string $site): string
    {
        return 'otpauth://totp/' . rawurlencode("PushMyLog:$user@$site") . '?' . http_build_query(['secret' => $secret, 'issuer' => 'PushMyLog']);
    }
}
