<?php
declare(strict_types=1);

require_once __DIR__ . '/Security.php';

final class DiepthaoAccount
{
    public readonly DiepthaoSecurity $security;

    public function __construct(public readonly NghiAdminStore $store, private readonly string $keyFile)
    {
        $this->security = new DiepthaoSecurity($store, $keyFile);
    }

    public function migrate(): void
    {
        $this->store->db->exec('CREATE TABLE IF NOT EXISTS diepthao_profile (
            uid TEXT PRIMARY KEY REFERENCES nghi_users(uid), email TEXT NOT NULL
        ); CREATE TABLE IF NOT EXISTS diepthao_session_version (
            uid TEXT PRIMARY KEY REFERENCES nghi_users(uid), version TEXT NOT NULL
        ); CREATE TABLE IF NOT EXISTS diepthao_mfa (
            uid TEXT PRIMARY KEY REFERENCES nghi_users(uid), generation TEXT NOT NULL, secret TEXT NOT NULL,
            last_counter INTEGER NOT NULL
        ); CREATE TABLE IF NOT EXISTS diepthao_recovery (
            uid TEXT NOT NULL REFERENCES diepthao_mfa(uid) ON DELETE CASCADE, code_hash TEXT NOT NULL,
            PRIMARY KEY (uid, code_hash)
        ); CREATE TABLE IF NOT EXISTS diepthao_signins (
            id INTEGER PRIMARY KEY, uid TEXT NOT NULL REFERENCES nghi_users(uid),
            product TEXT NOT NULL, host TEXT NOT NULL, happened_at INTEGER NOT NULL
        ); CREATE INDEX IF NOT EXISTS diepthao_signins_user ON diepthao_signins(uid, id DESC);
        CREATE TABLE IF NOT EXISTS diepthao_attempts (
            bucket TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL
        )');
        $this->security->migrate();
    }

    public function profile(string $uid): array|false
    {
        return $this->store->query('SELECT u.username, u.display_name, p.email, m.generation, v.version AS session_version
            FROM nghi_users u LEFT JOIN diepthao_profile p ON p.uid = u.uid
            LEFT JOIN diepthao_mfa m ON m.uid = u.uid LEFT JOIN diepthao_session_version v ON v.uid = u.uid
            WHERE u.uid = ? AND u.enabled = 1', [$uid])->fetch();
    }

    public function verified(array $profile, array $attributes): bool
    {
        $sid = $attributes['diepthao_device_session'][0] ?? null;
        $uid = $attributes['uid'][0] ?? null;
        return ($profile['session_version'] ?? null) === ($attributes['diepthao_session'][0] ?? null)
            && ($profile['generation'] === null || $profile['generation'] === ($attributes['diepthao_mfa'][0] ?? null))
            && ($sid === null || (is_string($uid) && is_string($sid) && $this->security->sessionIsCurrent($uid, $sid)));
    }

    public function revokeSessions(string $uid): void
    {
        $this->store->db->beginTransaction();
        try {
            $this->store->revokeUserSessions($uid);
            $this->security->event($uid, 'session.all_revoked', true);
            $this->store->db->commit();
        } catch (Throwable $error) {
            $this->store->db->rollBack();
            throw $error;
        }
    }

    public function verifyPassword(string $uid, mixed $password): bool
    {
        $hash = $this->store->query('SELECT password_hash FROM nghi_users WHERE uid = ? AND enabled = 1', [$uid])->fetchColumn();
        return is_string($hash) && is_string($password) && $password !== '' && strlen($password) <= 72
            && !str_contains($password, "\0") && password_verify($password, $hash);
    }

    public function updateProfile(string $uid, array $fields): void
    {
        $username = NghiAdminStore::field($fields, 'username');
        $email = NghiAdminStore::field($fields, 'email');
        if (!preg_match('/\A[a-z0-9][a-z0-9._-]{2,63}\z/', $username)) {
            throw new DomainException('Tên đăng nhập cần 3–64 ký tự, gồm chữ thường, số, dấu chấm, gạch dưới hoặc gạch ngang.');
        }
        if ($email !== '' && (strlen($email) > 254 || !filter_var($email, FILTER_VALIDATE_EMAIL))) {
            throw new DomainException('Địa chỉ email chưa hợp lệ.');
        }

        $this->store->db->beginTransaction();
        try {
            $updated = $this->store->query('UPDATE nghi_users SET username = ? WHERE uid = ? AND enabled = 1
               AND NOT EXISTS (SELECT 1 FROM nghi_users WHERE username = ? AND uid <> ?)', [$username, $uid, $username, $uid]);
            if (!$updated->rowCount()) {
                throw new DomainException('Tên đăng nhập đã được sử dụng hoặc tài khoản đã bị khóa.');
            }
            $this->store->query('INSERT INTO diepthao_profile (uid, email) VALUES (?, ?)
                ON CONFLICT(uid) DO UPDATE SET email = excluded.email', [$uid, $email]);
            if ($email === '') {
                $this->store->query('DELETE FROM diepthao_verified_email WHERE uid = ?', [$uid]);
                $this->store->query('DELETE FROM diepthao_email_token WHERE uid = ?', [$uid]);
            }
            $this->store->db->commit();
        } catch (Throwable $error) {
            $this->store->db->rollBack();
            throw $error;
        }
    }

    public function countAttempt(string $bucket, int $window, int $max): bool
    {
        $key = hash('sha256', $bucket);
        $now = time();
        if (random_int(1, 100) === 1) {
            $this->store->query('DELETE FROM diepthao_attempts WHERE expires_at <= ?', [$now]);
        }
        $attempt = $this->store->query('INSERT INTO diepthao_attempts (bucket, expires_at, attempts) VALUES (?, ?, 1)
             ON CONFLICT(bucket) DO UPDATE SET attempts = CASE WHEN expires_at <= ? THEN 1 ELSE min(attempts + 1, ?) END,
               expires_at = CASE WHEN expires_at <= ? THEN excluded.expires_at ELSE expires_at END RETURNING attempts',
            [$key, $now + $window, $now, $max + 1, $now])->fetchColumn();
        return (int) $attempt <= $max;
    }

    public function clearAttempts(string $bucket): void
    {
        $this->store->query('DELETE FROM diepthao_attempts WHERE bucket = ?', [hash('sha256', $bucket)]);
    }

    public function record(string $uid, string $product, string $host): void
    {
        $this->store->query('INSERT INTO diepthao_signins (uid, product, host, happened_at) VALUES (?, ?, ?, ?)',
            [$uid, $product, $host, time()]);
    }

    public function history(string $uid): array
    {
        return $this->store->query('SELECT product, host, happened_at FROM diepthao_signins
            WHERE uid = ? ORDER BY id DESC LIMIT 50', [$uid])->fetchAll();
    }

    public static function setupKey(string $secret): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        foreach (str_split($secret) as $byte) {
            $bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
        }
        $key = '';
        foreach (str_split($bits, 5) as $chunk) {
            $key .= $alphabet[bindec(str_pad($chunk, 5, '0'))];
        }
        return $key;
    }

    public static function counter(string $secret, string $code, int $time): ?int
    {
        if (!preg_match('/\A[0-9]{6}\z/', $code)) {
            return null;
        }
        $step = intdiv($time, 30);
        for ($counter = max(0, $step - 1); $counter <= $step + 1; ++$counter) {
            $hash = hash_hmac('sha1', pack('J', $counter), $secret, true);
            $offset = ord($hash[19]) & 15;
            $value = unpack('N', substr($hash, $offset, 4))[1] & 0x7fffffff;
            if (hash_equals(sprintf('%06d', $value % 1000000), $code)) {
                return $counter;
            }
        }
        return null;
    }

    private function encryptionKey(): string
    {
        $key = file_get_contents($this->keyFile);
        if (!is_string($key) || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new RuntimeException('Invalid DIEPTHAO encryption key.');
        }
        return $key;
    }

    public function enableMfa(string $uid, string $secret, string $code): array
    {
        $counter = self::counter($secret, $code, time());
        if ($counter === null) {
            throw new DomainException('Mã xác thực chưa đúng. Hãy nhập mã mới trong ứng dụng xác thực.');
        }
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = base64_encode($nonce . sodium_crypto_secretbox($secret, $nonce, $this->encryptionKey()));
        $generation = bin2hex(random_bytes(16));
        $this->store->db->beginTransaction();
        try {
            $insert = $this->store->query('INSERT INTO diepthao_mfa (uid, generation, secret, last_counter)
                SELECT uid, ?, ?, ? FROM nghi_users WHERE uid = ? AND enabled = 1 ON CONFLICT(uid) DO NOTHING',
                [$generation, $ciphertext, $counter, $uid]);
            if (!$insert->rowCount()) {
                throw new DomainException('Trạng thái 2FA đã thay đổi. Hãy tải lại trang.');
            }
            $codes = [];
            for ($i = 0; $i < 8; ++$i) {
                $code = strtoupper(bin2hex(random_bytes(8)));
                $codes[] = implode('-', str_split($code, 4));
                $this->store->query('INSERT INTO diepthao_recovery VALUES (?, ?)', [$uid, hash('sha256', $code)]);
            }
            $this->store->revokeUserSessions($uid);
            $this->security->event($uid, 'mfa.enabled', true);
            $this->store->db->commit();
            return $codes;
        } catch (Throwable $error) {
            $this->store->db->rollBack();
            throw $error;
        }
    }

    public function disableMfa(string $uid, string $generation): void
    {
        $this->store->db->beginTransaction();
        try {
            if (!$this->store->query('DELETE FROM diepthao_mfa WHERE uid = ? AND generation = ?', [$uid, $generation])->rowCount()) {
                throw new DomainException('Trạng thái 2FA đã thay đổi. Hãy tải lại trang.');
            }
            $this->store->revokeUserSessions($uid);
            $this->security->event($uid, 'mfa.disabled', true);
            $this->store->db->commit();
        } catch (Throwable $error) {
            $this->store->db->rollBack();
            throw $error;
        }
    }

    public function verifyMfa(string $uid, string $generation, string $submitted): bool
    {
        $code = strtoupper(str_replace(['-', ' '], '', $submitted));
        if (preg_match('/\A[0-9A-F]{16}\z/', $code)) {
            return $this->store->query('DELETE FROM diepthao_recovery WHERE uid = ? AND code_hash = ?
                AND EXISTS (SELECT 1 FROM diepthao_mfa WHERE uid = ? AND generation = ?)',
                [$uid, hash('sha256', $code), $uid, $generation])->rowCount() === 1;
        }
        $saved = $this->store->query('SELECT secret FROM diepthao_mfa WHERE uid = ? AND generation = ?', [$uid, $generation])->fetchColumn();
        if (!is_string($saved)) {
            return false;
        }
        $blob = base64_decode($saved, true);
        if ($blob === false || strlen($blob) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            throw new RuntimeException('Invalid DIEPTHAO authentication secret.');
        }
        $length = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        $secret = sodium_crypto_secretbox_open(substr($blob, $length), substr($blob, 0, $length), $this->encryptionKey());
        if ($secret === false) {
            throw new RuntimeException('Could not decrypt DIEPTHAO authentication secret.');
        }
        $counter = self::counter($secret, $code, time());
        return $counter !== null && $this->store->query('UPDATE diepthao_mfa SET last_counter = ?
            WHERE uid = ? AND generation = ? AND last_counter < ?', [$counter, $uid, $generation, $counter])->rowCount() === 1;
    }
}
