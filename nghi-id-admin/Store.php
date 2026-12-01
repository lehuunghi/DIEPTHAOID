<?php
declare(strict_types=1);

final class NghiAdminStore
{
    public readonly PDO $db;

    public function __construct(string $file)
    {
        if (!is_file($file)) {
            throw new RuntimeException('Không tìm thấy cơ sở dữ liệu Nghi ID.');
        }
        $this->db = new PDO('sqlite:' . $file, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $this->db->exec('PRAGMA foreign_keys = ON');
        $this->db->exec('PRAGMA busy_timeout = 5000');
    }

    public function initialize(): void
    {
        $this->db->exec(
            'CREATE TABLE IF NOT EXISTS nghi_admin (
                uid TEXT PRIMARY KEY REFERENCES nghi_users(uid), granted_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nghi_admin_audit (
                id INTEGER PRIMARY KEY, happened_at TEXT NOT NULL, actor TEXT NOT NULL,
                action TEXT NOT NULL, target TEXT NOT NULL
            );'
        );
    }

    public function query(string $sql, array $values = []): PDOStatement
    {
        $statement = $this->db->prepare($sql);
        $statement->execute($values);
        return $statement;
    }

    public function admin(string $uid): array|false
    {
        return $this->query(
            'SELECT u.uid, u.username, u.display_name FROM nghi_admin a
             JOIN nghi_users u ON u.uid = a.uid WHERE a.uid = ? AND u.enabled = 1',
            [$uid]
        )->fetch();
    }

    public function audit(string $actor, string $action, string $target): void
    {
        $this->query(
            'INSERT INTO nghi_admin_audit (happened_at, actor, action, target) VALUES (?, ?, ?, ?)',
            [gmdate('Y-m-d H:i:s'), $actor, $action, $target]
        );
    }

    public static function field(array $fields, string $key): string
    {
        return is_string($fields[$key] ?? null) ? trim($fields[$key]) : '';
    }

    public static function password(array $fields): string
    {
        $password = $fields['password'] ?? '';
        if (!is_string($password) || strlen($password) > 72 || !preg_match('/\A[^\x00\r\n]{15,}\z/u', $password)) {
            throw new DomainException('Mật khẩu cần ít nhất 15 ký tự và tối đa 72 byte.');
        }
        if ($password !== ($fields['repeat'] ?? null)) {
            throw new DomainException('Mật khẩu nhập lại chưa khớp.');
        }
        return password_hash($password, PASSWORD_DEFAULT);
    }

    // Call inside the transaction that changes the account or its credentials.
    public function revokeUserSessions(string $uid): void
    {
        $this->query('UPDATE diepthao_device_session SET revoked_at = ? WHERE uid = ? AND revoked_at IS NULL', [time(), $uid]);
        $this->query("DELETE FROM diepthao_email_token WHERE uid = ? AND purpose = 'reset'", [$uid]);
        $this->query('INSERT INTO diepthao_session_version (uid, version) VALUES (?, ?)
            ON CONFLICT(uid) DO UPDATE SET version = excluded.version', [$uid, bin2hex(random_bytes(16))]);
        $this->query('UPDATE oidc_refresh_token SET is_revoked = 1 WHERE is_revoked = 0 AND access_token_id IN
            (SELECT id FROM oidc_access_token WHERE user_id = ?)', [$uid]);
        $this->query('UPDATE oidc_access_token SET is_revoked = 1 WHERE user_id = ? AND is_revoked = 0', [$uid]);
        $this->query('UPDATE oidc_auth_code SET is_revoked = 1 WHERE user_id = ? AND is_revoked = 0', [$uid]);
    }

    public function changeOwnPassword(string $uid, string $current, array $fields): bool
    {
        $hash = self::password($fields);
        $user = $this->query(
            'SELECT username, password_hash FROM nghi_users WHERE uid = ? AND enabled = 1', [$uid]
        )->fetch();
        if (!$user || $current === '' || strlen($current) > 72 || str_contains($current, "\0")
            || !password_verify($current, $user['password_hash'])) {
            return false;
        }
        $this->db->beginTransaction();
        try {
            $updated = $this->query(
                'UPDATE nghi_users SET password_hash = ? WHERE uid = ? AND enabled = 1 AND password_hash = ?',
                [$hash, $uid, $user['password_hash']]
            )->rowCount() === 1;
            if ($updated) {
                $this->revokeUserSessions($uid);
                $this->audit($user['username'], 'user.password.self', $user['username']);
            }
            $this->db->commit();
            return $updated;
        } catch (Throwable $error) {
            $this->db->rollBack();
            throw $error;
        }
    }

    private static function requiredText(array $fields, string $key, int $limit): string
    {
        $text = self::field($fields, $key);
        if ($text === '' || strlen($text) > $limit || preg_match('/[\x00-\x1f\x7f]/', $text)) {
            throw new DomainException('Vui lòng nhập tên hợp lệ.');
        }
        return $text;
    }

    private static function urls(string $input, bool $required): array
    {
        $lines = preg_split('/\R/', $input, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        if (($required && !$lines) || count($lines) > 10) {
            throw new DomainException('Nhập từ một đến mười URL HTTPS, mỗi dòng một URL.');
        }
        $urls = [];
        foreach ($lines as $line) {
            $url = trim($line);
            $parts = parse_url($url);
            if (!filter_var($url, FILTER_VALIDATE_URL) || !is_array($parts)
                || ($parts['scheme'] ?? '') !== 'https' || !isset($parts['host'])
                || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])
                || str_contains($url, '*') || str_contains($url, '\\') || strlen($url) > 2048) {
                throw new DomainException('Mỗi URL phải dùng HTTPS và là một địa chỉ chính xác.');
            }
            $urls[] = $url;
        }
        return array_values(array_unique($urls));
    }

    public function change(array $admin, string $action, array $fields): ?array
    {
        $this->db->beginTransaction();
        try {
            $id = self::field($fields, 'id');
            $secret = null;
            $target = match ($action) {
                'user.create' => $this->createUser($fields),
                'user.update', 'user.password', 'user.toggle' => $this->updateUser($id, $action, $fields),
                'client.create', 'client.update', 'client.toggle', 'client.rotate' =>
                    $this->changeClient($id, $action, $fields, $secret),
                default => throw new DomainException('Thao tác không hợp lệ.'),
            };
            $this->audit($admin['username'], $action, $target);
            $this->db->commit();
            return $secret;
        } catch (Throwable $error) {
            $this->db->rollBack();
            throw $error;
        }
    }

    private function createUser(array $fields): string
    {
        $username = self::field($fields, 'username');
        if (!preg_match('/\A[a-z0-9][a-z0-9._-]{2,63}\z/D', $username)) {
            throw new DomainException('Tên đăng nhập cần 3–64 ký tự, dùng chữ thường, số, dấu chấm, gạch dưới hoặc gạch ngang.');
        }
        if ($this->query('SELECT 1 FROM nghi_users WHERE username = ?', [$username])->fetchColumn()) {
            throw new DomainException('Tên đăng nhập này đã tồn tại.');
        }
        $this->query(
            'INSERT INTO nghi_users (uid, username, display_name, password_hash) VALUES (?, ?, ?, ?)',
            [bin2hex(random_bytes(16)), $username, self::requiredText($fields, 'name', 180), self::password($fields)]
        );
        return $username;
    }

    private function updateUser(string $id, string $action, array $fields): string
    {
        $user = $this->query(
            'SELECT u.username, u.enabled, (a.uid IS NOT NULL) AS administrator FROM nghi_users u
             LEFT JOIN nghi_admin a ON a.uid = u.uid WHERE u.uid = ?', [$id]
        )->fetch();
        if (!$user) {
            throw new DomainException('Không tìm thấy tài khoản.');
        }
        if ($user['administrator'] && $action !== 'user.update') {
            throw new DomainException('Dùng Terminal cPanel để quản lý mật khẩu và trạng thái của tài khoản quản trị.');
        }
        match ($action) {
            'user.update' => $this->query('UPDATE nghi_users SET display_name = ? WHERE uid = ?',
                [self::requiredText($fields, 'name', 180), $id]),
            'user.password' => $this->query('UPDATE nghi_users SET password_hash = ? WHERE uid = ?',
                [self::password($fields), $id]),
            'user.toggle' => $this->query('UPDATE nghi_users SET enabled = ? WHERE uid = ?',
                [(int) !$user['enabled'], $id]),
        };
        if ($action === 'user.password' || ($action === 'user.toggle' && $user['enabled'])) {
            $this->revokeUserSessions($id);
        }
        return $user['username'];
    }

    private function changeClient(string $id, string $action, array $fields, ?array &$issued): string
    {
        if ($action === 'client.create' || $action === 'client.update') {
            $name = self::requiredText($fields, 'name', 180);
            $description = self::field($fields, 'description');
            if (strlen($description) > 1000) {
                throw new DomainException('Mô tả có thể dài tối đa 1.000 byte.');
            }
            $redirects = json_encode(self::urls(self::field($fields, 'redirects'), true), JSON_THROW_ON_ERROR);
            $logout = json_encode(self::urls(self::field($fields, 'logout'), false), JSON_THROW_ON_ERROR);
            $now = gmdate('Y-m-d H:i:s');
        }
        if ($action === 'client.create') {
            $id = bin2hex(random_bytes(20));
            $confidential = self::field($fields, 'kind') === 'backend';
            $secret = bin2hex(random_bytes(32));
            $this->query(
                'INSERT INTO oidc_client (id, secret, name, description, auth_source, redirect_uri, scopes,
                 is_enabled, is_confidential, post_logout_redirect_uri, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)',
                [$id, $secret, $name, $description, 'nghi-users', $redirects, '["openid","profile"]',
                    (int) $confidential, $logout, $now, $now]
            );
            $issued = ['id' => $id, 'secret' => $confidential ? $secret : null];
            return $name . ' · ' . $id;
        }
        $client = $this->query(
            'SELECT id, name, is_enabled, is_confidential FROM oidc_client WHERE id = ? AND is_federated = 0', [$id]
        )->fetch();
        if (!$client) {
            throw new DomainException('Không tìm thấy sản phẩm có thể quản lý.');
        }
        if ($action === 'client.update') {
            $this->query('UPDATE oidc_client SET name = ?, description = ?, redirect_uri = ?,
                post_logout_redirect_uri = ?, updated_at = ? WHERE id = ?', [$name, $description, $redirects, $logout, $now, $id]);
        } elseif ($action === 'client.toggle') {
            $this->query('UPDATE oidc_client SET is_enabled = ?, updated_at = ? WHERE id = ?',
                [(int) !$client['is_enabled'], gmdate('Y-m-d H:i:s'), $id]);
        } elseif ($action === 'client.rotate') {
            if (!$client['is_confidential']) {
                throw new DomainException('Sản phẩm công khai không dùng client secret.');
            }
            if (self::field($fields, 'confirm') !== 'yes') {
                throw new DomainException('Xác nhận đổi client secret để tiếp tục.');
            }
            $secret = bin2hex(random_bytes(32));
            $this->query('UPDATE oidc_client SET secret = ?, updated_at = ? WHERE id = ?', [$secret, gmdate('Y-m-d H:i:s'), $id]);
            $issued = ['id' => $id, 'secret' => $secret];
        }
        return $client['name'] . ' · ' . $id;
    }
}
