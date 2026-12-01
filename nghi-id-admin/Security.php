<?php
declare(strict_types=1);

final class DiepthaoSecurity
{
    public const ORIGIN = 'https://id.diepthao.net';

    public const EVENTS = [
        'login.ok' => 'Đăng nhập thành công', 'login.failed' => 'Đăng nhập thất bại',
        'login.mfa_failed' => 'Xác thực hai lớp thất bại',
        'email.changed' => 'Thay đổi email hồ sơ', 'email.verified' => 'Xác minh email',
        'password.changed' => 'Đổi mật khẩu', 'password.recovered' => 'Khôi phục mật khẩu',
        'mfa.enabled' => 'Bật xác thực hai lớp', 'mfa.disabled' => 'Tắt xác thực hai lớp',
        'session.revoked' => 'Thu hồi một phiên', 'session.all_revoked' => 'Thu hồi mọi phiên',
        'logout' => 'Đăng xuất',
        'user.disabled' => 'Khóa tài khoản',
    ];

    public function __construct(private readonly NghiAdminStore $store, private readonly string $keyFile) {}

    public function migrate(): void
    {
        $this->store->db->exec('CREATE TABLE IF NOT EXISTS diepthao_device_session (
            sid TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES nghi_users(uid), agent TEXT NOT NULL,
            created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, expires_at INTEGER NOT NULL,
            revoked_at INTEGER
        ); CREATE INDEX IF NOT EXISTS diepthao_device_user ON diepthao_device_session(uid, expires_at);
        CREATE TABLE IF NOT EXISTS diepthao_oidc_session (
            code_id TEXT PRIMARY KEY, sid TEXT NOT NULL REFERENCES diepthao_device_session(sid) ON DELETE CASCADE
        ); CREATE INDEX IF NOT EXISTS diepthao_oidc_sid ON diepthao_oidc_session(sid);
        CREATE TABLE IF NOT EXISTS diepthao_security_event (
            id INTEGER PRIMARY KEY, uid TEXT, event TEXT NOT NULL, happened_at INTEGER NOT NULL, agent TEXT NOT NULL
        ); CREATE INDEX IF NOT EXISTS diepthao_event_user ON diepthao_security_event(uid, id DESC);
        CREATE TABLE IF NOT EXISTS diepthao_verified_email (
            uid TEXT PRIMARY KEY REFERENCES nghi_users(uid), email TEXT NOT NULL, verified_at INTEGER NOT NULL
        ); CREATE TABLE IF NOT EXISTS diepthao_email_token (
            digest TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES nghi_users(uid), purpose TEXT NOT NULL,
            email TEXT NOT NULL, expires_at INTEGER NOT NULL, UNIQUE(uid, purpose)
        ); CREATE TABLE IF NOT EXISTS diepthao_mail_queue (
            id INTEGER PRIMARY KEY, payload TEXT NOT NULL, created_at INTEGER NOT NULL,
            available_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
        );
        CREATE TRIGGER IF NOT EXISTS diepthao_check_code_session BEFORE INSERT ON oidc_auth_code
        WHEN EXISTS (SELECT 1 FROM diepthao_oidc_session m JOIN diepthao_device_session s ON s.sid = m.sid
            WHERE m.code_id = NEW.id AND (s.revoked_at IS NOT NULL OR s.expires_at <= unixepoch()))
        BEGIN SELECT RAISE(ABORT, \'DIEPTHAO session ended\'); END;
        CREATE TRIGGER IF NOT EXISTS diepthao_check_access_session BEFORE INSERT ON oidc_access_token
        WHEN EXISTS (SELECT 1 FROM diepthao_oidc_session m JOIN diepthao_device_session s ON s.sid = m.sid
            WHERE m.code_id = NEW.auth_code_id AND (s.revoked_at IS NOT NULL OR s.expires_at <= unixepoch()))
        BEGIN SELECT RAISE(ABORT, \'DIEPTHAO session ended\'); END;
        CREATE TRIGGER IF NOT EXISTS diepthao_check_refresh_session BEFORE INSERT ON oidc_refresh_token
        WHEN EXISTS (SELECT 1 FROM diepthao_oidc_session m JOIN diepthao_device_session s ON s.sid = m.sid
            WHERE m.code_id = NEW.auth_code_id AND (s.revoked_at IS NOT NULL OR s.expires_at <= unixepoch()))
        BEGIN SELECT RAISE(ABORT, \'DIEPTHAO session ended\'); END;');
    }

    public static function browserLabel(): string
    {
        $agent = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 512);
        $browser = match (true) {
            str_contains($agent, 'Edg') => 'Edge', str_contains($agent, 'Firefox') || str_contains($agent, 'FxiOS') => 'Firefox',
            str_contains($agent, 'Chrome') || str_contains($agent, 'CriOS') => 'Chrome',
            str_contains($agent, 'Safari') => 'Safari', default => 'Trình duyệt khác',
        };
        $platform = match (true) {
            str_contains($agent, 'Android') => 'Android', str_contains($agent, 'iPhone') || str_contains($agent, 'iPad') => 'iOS',
            str_contains($agent, 'Windows') => 'Windows', str_contains($agent, 'Mac') => 'macOS',
            str_contains($agent, 'Linux') => 'Linux', default => '',
        };
        return $platform === '' ? $browser : $browser . ' · ' . $platform;
    }

    public function event(?string $uid, string $event, bool $notify = false, ?string $recipient = null): void
    {
        $this->store->query('INSERT INTO diepthao_security_event (uid, event, happened_at, agent) VALUES (?, ?, ?, ?)',
            [$uid, $event, time(), self::browserLabel()]);
        if ($notify && $uid !== null && ($email = $recipient ?? $this->verifiedEmail($uid)) !== null) {
            $this->queue($email, 'Cảnh báo bảo mật DIEPTHAO ID',
                (self::EVENTS[$event] ?? $event) . ' vào ' . gmdate('d/m/Y H:i:s', time() + 25200)
                . " (giờ Việt Nam).\n\nNếu bạn không thực hiện thao tác này, hãy kiểm tra tài khoản tại " . self::ORIGIN . '/manager.php#bao-mat');
        }
    }

    public function events(?string $uid, int $offset = 0): array
    {
        if ($uid !== null) {
            return $this->store->query('SELECT event, happened_at, agent FROM diepthao_security_event
                WHERE uid = ? ORDER BY id DESC LIMIT 20', [$uid])->fetchAll();
        }
        return $this->store->query('SELECT e.event, e.happened_at, e.agent, u.username FROM diepthao_security_event e
            LEFT JOIN nghi_users u ON u.uid = e.uid ORDER BY e.id DESC LIMIT 21 OFFSET ' . max(0, $offset))->fetchAll();
    }

    public function openSession(string $uid): string
    {
        $sid = bin2hex(random_bytes(24));
        $now = time();
        $this->store->query('INSERT INTO diepthao_device_session (sid, uid, agent, created_at, last_seen, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)', [$sid, $uid, self::browserLabel(), $now, $now, $now + 28800]);
        $this->event($uid, 'login.ok');
        return $sid;
    }

    public function sessionIsCurrent(string $uid, string $sid): bool
    {
        $now = time();
        $seen = $this->store->query('SELECT last_seen FROM diepthao_device_session
            WHERE sid = ? AND uid = ? AND revoked_at IS NULL AND expires_at > ?', [$sid, $uid, $now])->fetchColumn();
        if ($seen === false) {
            return false;
        }
        if ((int) $seen < $now - 60) {
            $this->store->query('UPDATE diepthao_device_session SET last_seen = ? WHERE sid = ? AND revoked_at IS NULL', [$now, $sid]);
        }
        return true;
    }

    public function sessions(string $uid): array
    {
        return $this->store->query('SELECT sid, agent, created_at, last_seen FROM diepthao_device_session
            WHERE uid = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_seen DESC LIMIT 50', [$uid, time()])->fetchAll();
    }

    public function bindOidcCode(string $uid, string $sid, string $code): void
    {
        if (!$this->store->query('INSERT INTO diepthao_oidc_session (code_id, sid)
            SELECT ?, sid FROM diepthao_device_session WHERE sid = ? AND uid = ? AND revoked_at IS NULL AND expires_at > ?',
            [$code, $sid, $uid, time()])->rowCount()) {
            throw new RuntimeException('DIEPTHAO session ended before authorization.');
        }
    }

    public function revokeSession(string $uid, string $sid, bool $notify = true): void
    {
        $this->store->db->beginTransaction();
        try {
            if (!$this->store->query('UPDATE diepthao_device_session SET revoked_at = ? WHERE uid = ? AND sid = ? AND revoked_at IS NULL',
                [time(), $uid, $sid])->rowCount()) {
                throw new DomainException('Phiên đã kết thúc hoặc không thuộc tài khoản của bạn.');
            }
            $this->store->query('UPDATE oidc_auth_code SET is_revoked = 1 WHERE user_id = ? AND id IN
                (SELECT code_id FROM diepthao_oidc_session WHERE sid = ?)', [$uid, $sid]);
            $this->store->query('UPDATE oidc_access_token SET is_revoked = 1 WHERE user_id = ? AND auth_code_id IN
                (SELECT code_id FROM diepthao_oidc_session WHERE sid = ?)', [$uid, $sid]);
            $this->store->query('UPDATE oidc_refresh_token SET is_revoked = 1 WHERE access_token_id IN
                (SELECT id FROM oidc_access_token WHERE user_id = ? AND auth_code_id IN
                (SELECT code_id FROM diepthao_oidc_session WHERE sid = ?))', [$uid, $sid]);
            $this->event($uid, $notify ? 'session.revoked' : 'logout', $notify);
            $this->store->db->commit();
        } catch (Throwable $error) {
            $this->store->db->rollBack();
            throw $error;
        }
    }

    public function verifiedEmail(string $uid): ?string
    {
        $email = $this->store->query('SELECT email FROM diepthao_verified_email WHERE uid = ?', [$uid])->fetchColumn();
        return is_string($email) ? $email : null;
    }

    public function issueEmailLink(string $uid, string $purpose, string $email): void
    {
        $now = time();
        $raw = bin2hex(random_bytes(32));
        $isVerification = $purpose === 'verify';
        $minutes = $isVerification ? 60 : 20;
        $this->store->db->beginTransaction();
        try {
            $insert = $this->store->query('INSERT INTO diepthao_email_token (digest, uid, purpose, email, expires_at)
                VALUES (?, ?, ?, ?, ?) ON CONFLICT(uid, purpose) DO UPDATE SET digest = excluded.digest,
                email = excluded.email, expires_at = excluded.expires_at WHERE diepthao_email_token.email <> excluded.email
                    OR diepthao_email_token.expires_at <= ?',
                [hash('sha256', $raw), $uid, $purpose, $email, $now + 60 * $minutes, $now + 60 * $minutes - 90]);
            if ($insert->rowCount() === 1) {
                $subject = $isVerification ? 'Xác minh email DIEPTHAO ID' : 'Đặt lại mật khẩu DIEPTHAO ID';
                $this->queue($email, $subject, $subject . " bằng liên kết dùng một lần sau:\n\n"
                    . self::ORIGIN . '/khoi-phuc.php?token=' . $raw . "\n\nLiên kết hết hạn sau $minutes phút.");
            }
            $this->store->db->commit();
        } catch (Throwable $error) {
            $this->store->db->rollBack();
            throw $error;
        }
    }

    public function token(string $raw): array|false
    {
        if (!preg_match('/\A[0-9a-f]{64}\z/', $raw)) {
            return false;
        }
        return $this->store->query('SELECT t.digest, t.uid, t.purpose, t.email, m.generation FROM diepthao_email_token t
            JOIN nghi_users u ON u.uid = t.uid LEFT JOIN diepthao_mfa m ON m.uid = t.uid
            LEFT JOIN diepthao_verified_email v ON v.uid = t.uid LEFT JOIN diepthao_profile p ON p.uid = t.uid
            WHERE t.digest = ? AND t.expires_at > ? AND u.enabled = 1 AND
            ((t.purpose = \'verify\' AND t.email = p.email) OR (t.purpose = \'reset\' AND t.email = v.email))',
            [hash('sha256', $raw), time()])->fetch();
    }

    public function consumeEmailLink(string $raw, array $fields, DiepthaoAccount $account): string
    {
        $this->store->db->beginTransaction();
        try {
            $entry = $this->token($raw);
            if (!$entry) {
                throw new DomainException('Liên kết đã hết hạn hoặc đã được sử dụng.');
            }
            $uid = $entry['uid'];
            if ($entry['purpose'] === 'verify') {
                $this->store->query('INSERT INTO diepthao_verified_email VALUES (?, ?, ?) ON CONFLICT(uid)
                    DO UPDATE SET email = excluded.email, verified_at = excluded.verified_at', [$uid, $entry['email'], time()]);
                $this->store->query("DELETE FROM diepthao_email_token WHERE uid = ? AND purpose = 'reset'", [$uid]);
                $this->event($uid, 'email.verified', true);
            } else {
                $password = NghiAdminStore::password($fields);
                if ($entry['generation'] !== null && !$account->verifyMfa($uid, $entry['generation'], NghiAdminStore::field($fields, 'code'))) {
                    throw new DomainException('Mã xác thực hoặc mã dự phòng không hợp lệ.');
                }
                $this->store->query('UPDATE nghi_users SET password_hash = ? WHERE uid = ? AND enabled = 1', [$password, $uid]);
                $this->store->revokeUserSessions($uid);
                $this->event($uid, 'password.recovered', true);
            }
            $this->store->query('DELETE FROM diepthao_email_token WHERE digest = ?', [$entry['digest']]);
            $this->store->db->commit();
            return $entry['purpose'];
        } catch (Throwable $error) {
            $this->store->db->rollBack();
            throw $error;
        }
    }

    private function mailKey(): string
    {
        $key = file_get_contents($this->keyFile);
        if (!is_string($key) || strlen($key) !== 32) {
            throw new RuntimeException('Invalid DIEPTHAO mail encryption key.');
        }
        return hash_hmac('sha256', 'DIEPTHAO security mail v1', $key, true);
    }

    private function queue(string $email, string $subject, string $body): void
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $payload = base64_encode($nonce . sodium_crypto_secretbox(json_encode([$email, $subject, $body], JSON_THROW_ON_ERROR), $nonce, $this->mailKey()));
        $this->store->query('INSERT INTO diepthao_mail_queue (payload, created_at, available_at) VALUES (?, ?, ?)', [$payload, time(), time()]);
    }

    public function deliverMail(callable $send): void
    {
        $now = time();
        $this->store->query('DELETE FROM diepthao_mail_queue WHERE created_at < ?', [$now - 900]);
        $this->store->query('DELETE FROM diepthao_email_token WHERE expires_at <= ?', [$now]);
        $this->store->query('DELETE FROM diepthao_security_event WHERE happened_at < ?', [$now - 90 * 86400]);
        foreach ($this->store->query('SELECT id, payload FROM diepthao_mail_queue WHERE available_at <= ? LIMIT 25', [$now])->fetchAll() as $row) {
            $encoded = base64_decode($row['payload'], true);
            $length = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
            $text = sodium_crypto_secretbox_open(substr($encoded, $length), substr($encoded, 0, $length), $this->mailKey());
            [$email, $subject, $body] = json_decode($text, true, 512, JSON_THROW_ON_ERROR);
            if ($send($email, $subject, $body)) {
                $this->store->query('DELETE FROM diepthao_mail_queue WHERE id = ?', [$row['id']]);
            } else {
                $this->store->query('UPDATE diepthao_mail_queue SET available_at = ?, attempts = attempts + 1 WHERE id = ?', [$now + 180, $row['id']]);
            }
        }
    }
}
