<?php
declare(strict_types=1);

namespace SimpleSAML\Module\diepthao\Auth\Source;

use SimpleSAML\Error\Error;
use SimpleSAML\Module\sqlauth\Auth\Source\SQL2;

final class PasswordSource extends SQL2
{
    private static function account(): \DiepthaoAccount
    {
        $app = dirname(__DIR__, 5);
        require_once $app . '/admin-panel/Store.php';
        require_once $app . '/admin-panel/Account.php';
        return new \DiepthaoAccount(new \NghiAdminStore($app . '/private-data/nghi.sqlite'), $app . '/private-data/mfa.key');
    }

    public static function sessionIsCurrent(array $attributes): bool
    {
        $uid = $attributes['uid'][0] ?? null;
        if (!is_string($uid)) {
            return false;
        }
        $account = self::account();
        $profile = $account->profile($uid);
        if (!$profile || !$account->verified($profile, $attributes)) {
            return false;
        }
        self::watchLogout($attributes);
        return true;
    }

    public static function watchLogout(array $attributes): void
    {
        $sid = $attributes['diepthao_device_session'][0] ?? null;
        if (!is_string($sid)) {
            return;
        }
        $session = \SimpleSAML\Session::getSessionFromRequest();
        if (!$session->getData('diepthao-device', $sid)) {
            $session->registerLogoutHandler('nghi-users', self::class, 'onLogout');
            $session->setData('diepthao-device', $sid, true, \SimpleSAML\Session::DATA_TIMEOUT_SESSION_END);
        }
    }

    public static function onLogout(): void
    {
        $session = \SimpleSAML\Session::getSessionFromRequest();
        $attributes = $session->getAuthData('nghi-users', 'Attributes');
        $uid = $attributes['uid'][0] ?? null;
        $sid = $attributes['diepthao_device_session'][0] ?? null;
        if (is_string($uid) && is_string($sid)) {
            try {
                self::account()->security->revokeSession($uid, $sid, false);
            } catch (\DomainException) {
                // The session was already revoked.
            } catch (\Throwable $error) {
                error_log('DIEPTHAO logout event failed: ' . $error::class);
            }
        }
    }

    public static function bindOidcCode(string $uid, string $code): void
    {
        $auth = new \SimpleSAML\Auth\Simple('nghi-users');
        if (!$auth->isAuthenticated()) {
            return;
        }
        $attributes = $auth->getAttributes();
        $sid = $attributes['diepthao_device_session'][0] ?? null;
        if (is_string($sid) && ($attributes['uid'][0] ?? null) === $uid) {
            self::account()->security->bindOidcCode($uid, $sid, $code);
        }
    }

    protected function login(string $username, #[\SensitiveParameter] string $password): array
    {
        $account = self::account();
        $ip = $_SERVER['REMOTE_ADDR'] ?? '';
        $bucket = 'login:' . $ip . ':' . strtolower(substr($username, 0, 64));
        if (!$account->countAttempt('login-ip:' . $ip, 300, 60) || !$account->countAttempt($bucket, 300, 10)
            || strlen($password) > 72 || str_contains($password, "\0")) {
            throw new Error('WRONGUSERPASS');
        }

        $before = $account->store->query('SELECT u.uid, v.version FROM nghi_users u
            LEFT JOIN diepthao_session_version v ON v.uid = u.uid WHERE u.username = ? AND u.enabled = 1', [$username])->fetch();
        $userBucket = $before ? 'login-user:' . $before['uid'] : null;
        if ($userBucket !== null && !$account->countAttempt($userBucket, 300, 20)) {
            throw new Error('WRONGUSERPASS');
        }

        try {
            $attributes = parent::login($username, $password);
        } catch (Error $error) {
            $account->security->event($before ? $before['uid'] : null, 'login.failed');
            throw $error;
        }
        $uid = $attributes['uid'][0] ?? null;
        $profile = is_string($uid) ? $account->profile($uid) : false;
        if (!$profile || !$before || $before['uid'] !== $uid || $before['version'] !== $profile['session_version']) {
            throw new Error('WRONGUSERPASS');
        }
        $generation = $profile['generation'];
        if ($generation !== null) {
            $code = \NghiAdminStore::field($_POST, 'diepthao_code');
            $mfaBucket = 'mfa:' . $uid;
            if ($code === '' || !$account->countAttempt($mfaBucket, 300, 8) || !$account->verifyMfa($uid, $generation, $code)) {
                $account->security->event($uid, 'login.mfa_failed');
                throw new Error('WRONGUSERPASS');
            }
            $account->clearAttempts($mfaBucket);
            $attributes['diepthao_mfa'] = [$generation];
        }
        $attributes['diepthao_device_session'] = [$account->security->openSession($uid)];
        if ($profile['session_version'] !== null) {
            $attributes['diepthao_session'] = [$profile['session_version']];
        }
        $account->clearAttempts($bucket);
        $account->clearAttempts($userBucket);
        return $attributes;
    }
}
