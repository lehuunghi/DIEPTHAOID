<?php
declare(strict_types=1);

$app = dirname(__DIR__, 2) . '/nghi-id-ssp';
require $app . '/public/_include.php';
require $app . '/admin-panel/Store.php';
require $app . '/admin-panel/Account.php';

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");

$auth = new SimpleSAML\Auth\Simple('nghi-users');
$auth->requireAuth(['ReturnTo' => 'https://id.diepthao.net/doi-mat-khau/', 'KeepPost' => false]);
$attributes = $auth->getAttributes();
$uid = $attributes['uid'][0] ?? null;
$store = new NghiAdminStore($app . '/private-data/nghi.sqlite');
$account = new DiepthaoAccount($store, $app . '/private-data/mfa.key');
$profile = is_string($uid) ? $account->profile($uid) : false;
if (!$profile) {
    http_response_code(403);
    exit('Không tìm thấy tài khoản đăng nhập.');
}
if (!$account->verified($profile, $attributes)) {
    header('Location: ' . $auth->getLogoutURL('https://id.diepthao.net/doi-mat-khau/'), true, 303);
    exit;
}

$session = SimpleSAML\Session::getSessionFromRequest();
$scope = 'diepthao-password-' . $uid;
$csrf = $session->getData($scope, 'csrf');
if (!is_string($csrf)) {
    $csrf = bin2hex(random_bytes(32));
    $session->setData($scope, 'csrf', $csrf, SimpleSAML\Session::DATA_TIMEOUT_SESSION_END);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($csrf, NghiAdminStore::field($_POST, 'csrf'))) {
        http_response_code(403);
        exit('Phiên thao tác đã hết hạn. Hãy tải lại trang.');
    }

    $bucket = 'account:' . $uid;
    $message = 'Bạn đã thử quá nhiều lần. Vui lòng thử lại sau 5 phút.';
    $ok = false;
    if ($account->countAttempt($bucket, 300, 8)) {
        try {
            $current = is_string($_POST['current'] ?? null) ? $_POST['current'] : '';
            $ok = $store->changeOwnPassword($uid, $current, $_POST);
            $message = $ok ? 'Đã cập nhật mật khẩu.' : 'Mật khẩu hiện tại không đúng hoặc tài khoản đã thay đổi.';
            if ($ok) {
                $account->clearAttempts($bucket);
                $account->security->event($uid, 'password.changed', true);
            }
        } catch (DomainException $error) {
            $message = $error->getMessage();
        } catch (Throwable $error) {
            error_log('DIEPTHAO password change failed: ' . $error::class . ' (' . $error->getCode() . ')');
            $message = 'Không lưu được mật khẩu. Vui lòng thử lại.';
        }
    }
    $session->setData($scope, 'flash', ['ok' => $ok, 'message' => $message], 120);
    header('Location: /doi-mat-khau/', true, 303);
    exit;
}

$flash = $session->getData($scope, 'flash');
$session->setData($scope, 'flash', null, 1);
?>
<!doctype html>
<html lang="vi">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Đổi mật khẩu · DIEPTHAO</title>
    <link rel="stylesheet" href="/diepthao-assets/font.css">
    <link rel="stylesheet" href="/admin/admin.css?v=4">
</head>
<body>
<main class="password-page">
    <header class="top"><h1>Đổi mật khẩu</h1></header>
    <?php if (is_array($flash)): ?>
    <p class="notice <?=$flash['ok'] ? '' : 'problem'?>" role="status"><?=htmlspecialchars($flash['message'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')?></p>
    <?php endif; ?>
    <form method="post" class="panel password-form">
        <input type="hidden" name="csrf" value="<?=htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8')?>">
        <label>Mật khẩu hiện tại<input name="current" type="password" autocomplete="current-password" required></label>
        <div class="password-fields">
            <label>Mật khẩu mới<input name="password" type="password" autocomplete="new-password" required minlength="15" maxlength="72"><small>Ít nhất 15 ký tự.</small></label>
            <label>Nhập lại mật khẩu mới<input name="repeat" type="password" autocomplete="new-password" required minlength="15" maxlength="72"></label>
        </div>
        <button>Lưu mật khẩu</button>
    </form>
    <a href="/manager.php#bao-mat">Về mục bảo mật</a>
</main>
</body>
</html>
