<?php
declare(strict_types=1);

namespace SimpleSAML\Module\diepthao\Auth\Source;

use SimpleSAML\Error\Error;
use SimpleSAML\Module\sqlauth\Auth\Source\SQL2;

final class PasswordSource extends SQL2
{
    protected function login(string $username, #[\SensitiveParameter] string $password): array
    {
        $app = dirname(__DIR__, 5);
        require_once $app . '/admin-panel/Store.php';
        require_once $app . '/admin-panel/Account.php';
        $account = new \DiepthaoAccount(new \NghiAdminStore($app . '/private-data/nghi.sqlite'), $app . '/private-data/mfa.key');
        $ip = $_SERVER['REMOTE_ADDR'] ?? '';
        $bucket = 'login:' . $ip . ':' . strtolower(substr($username, 0, 64));
        if (!$account->countAttempt($bucket, 300, 10) || strlen($password) > 72 || str_contains($password, "\0")) {
            throw new Error('WRONGUSERPASS');
        }

        $attributes = parent::login($username, $password);
        $uid = $attributes['uid'][0] ?? null;
        $profile = is_string($uid) ? $account->profile($uid) : false;
        if (!$profile) {
            throw new Error('WRONGUSERPASS');
        }
        $generation = $profile['generation'];
        if ($generation !== null) {
            $code = \NghiAdminStore::field($_POST, 'diepthao_code');
            $mfaBucket = 'mfa:' . $uid;
            if ($code === '' || !$account->countAttempt($mfaBucket, 300, 8) || !$account->verifyMfa($uid, $generation, $code)) {
                throw new Error('WRONGUSERPASS');
            }
            $account->clearAttempts($mfaBucket);
            $attributes['diepthao_mfa'] = [$generation];
        }
        $account->clearAttempts($bucket);
        return $attributes;
    }
}
