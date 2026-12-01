<?php
declare(strict_types=1);

namespace SimpleSAML\Module\diepthao\Auth\Process;

use SimpleSAML\Auth\ProcessingFilter;
use SimpleSAML\Error\Exception;

final class RecordSignIn extends ProcessingFilter
{
    public function process(array &$state): void
    {
        $attributes = $state['Attributes'] ?? [];
        $uid = $attributes['uid'][0] ?? null;
        if (!is_string($uid)) {
            return;
        }
        $app = dirname(__DIR__, 5);
        require_once $app . '/admin-panel/Store.php';
        require_once $app . '/admin-panel/Account.php';
        $account = new \DiepthaoAccount(new \NghiAdminStore($app . '/private-data/nghi.sqlite'), $app . '/private-data/mfa.key');
        $profile = $account->profile($uid);
        if (!$profile || !$account->verified($profile, $attributes)) {
            throw new Exception('Phiên đăng nhập DIEPTHAO đã thay đổi. Hãy đăng xuất và đăng nhập lại.');
        }

        $client = $state['Oidc']['RelyingPartyMetadata'] ?? [];
        $url = $state['Oidc']['AuthorizationRequestParameters']['redirect_uri'] ?? '';
        $host = is_string($url) ? parse_url($url, PHP_URL_HOST) : null;
        if (!is_string($host) || $host === '') {
            $registered = $client['redirect_uri'][0] ?? '';
            $host = is_string($registered) ? parse_url($registered, PHP_URL_HOST) : null;
        }
        $product = $client['name'] ?? $client['id'] ?? '';
        if (is_string($product) && $product !== '' && is_string($host) && $host !== '') {
            try {
                $account->record($uid, $product, $host);
            } catch (\PDOException $error) {
                error_log('DIEPTHAO login history write failed (' . $error->getCode() . ')');
            }
        }
    }
}
