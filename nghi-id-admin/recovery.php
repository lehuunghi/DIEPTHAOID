<?php
declare(strict_types=1);

$app = dirname(__DIR__) . '/nghi-id-ssp';
require $app . '/admin-panel/Store.php';
require $app . '/admin-panel/Account.php';

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_name('__Host-DIEPTHAO-Recovery');
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
$store = new NghiAdminStore($app . '/private-data/nghi.sqlite');
$account = new DiepthaoAccount($store, $app . '/private-data/mfa.key');

function redirectRecovery(): never
{
    header('Location: /khoi-phuc.php', true, 303);
    exit;
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['token'])) {
    $token = NghiAdminStore::field($_GET, 'token');
    unset($_SESSION['recovery_token']);
    if ($account->security->token($token)) {
        session_regenerate_id(true);
        $_SESSION['recovery_token'] = $token;
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    } else {
        $_SESSION['message'] = ['Liên kết đã hết hạn hoặc đã được sử dụng.', false];
    }
    redirectRecovery();
}

$token = $_SESSION['recovery_token'] ?? '';
$link = $account->security->token($token);
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf'], NghiAdminStore::field($_POST, 'csrf'))) {
        http_response_code(403);
        exit('Phiên thao tác đã hết hạn. Hãy tải lại trang.');
    }
    $action = NghiAdminStore::field($_POST, 'action');
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if ($action === 'request') {
        $started = hrtime(true);
        $message = ['Nếu thông tin khớp với tài khoản có email đã xác minh, hướng dẫn sẽ được gửi đến email đó.', true];
        try {
            $username = NghiAdminStore::field($_POST, 'username');
            $email = NghiAdminStore::field($_POST, 'email');
            if ($account->countAttempt('recovery-ip:' . $ip, 900, 12) && strlen($username) <= 64
                && strlen($email) <= 254 && filter_var($email, FILTER_VALIDATE_EMAIL)
                && $account->countAttempt('recovery-target:' . $username . ':' . strtolower($email), 900, 4)) {
                $entry = $store->query('SELECT u.uid, v.email FROM nghi_users u
                    JOIN diepthao_verified_email v ON v.uid = u.uid WHERE u.username = ? AND v.email = ? COLLATE NOCASE AND u.enabled = 1',
                    [$username, $email])->fetch();
                if ($entry) {
                    $account->security->issueEmailLink($entry['uid'], 'reset', $entry['email']);
                }
            }
        } catch (Throwable $error) {
            error_log('DIEPTHAO recovery request failed: ' . $error::class);
        }
        $wait = 180000 - (int) ((hrtime(true) - $started) / 1000);
        if ($wait > 0) {
            usleep($wait);
        }
    } elseif ($action === 'confirm') {
        try {
            if (!$link || !$account->countAttempt('recovery-confirm:' . $link['digest'], 900, 8)) {
                throw new DomainException('Liên kết không còn hợp lệ. Hãy yêu cầu liên kết mới.');
            }
            $purpose = $account->security->consumeEmailLink($token, $_POST, $account);
            unset($_SESSION['recovery_token']);
            $message = [$purpose === 'verify' ? 'Đã xác minh email.' : 'Đã đặt lại mật khẩu. Hãy đăng nhập bằng mật khẩu mới.', true];
        } catch (DomainException $error) {
            $message = [$error->getMessage(), false];
        } catch (Throwable $error) {
            error_log('DIEPTHAO email link failed: ' . $error::class);
            $message = ['Không hoàn tất được thao tác. Hãy thử lại.', false];
        }
    } else {
        http_response_code(400);
        exit('Thao tác không hợp lệ.');
    }
    $_SESSION['message'] = $message;
    redirectRecovery();
}

$message = $_SESSION['message'] ?? null;
unset($_SESSION['message']);
$verify = $link && $link['purpose'] === 'verify';
$title = $verify ? 'Xác minh email' : ($link ? 'Đặt lại mật khẩu' : 'Khôi phục mật khẩu');
?>
<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?=h($title)?> · DIEPTHAO</title><link rel="stylesheet" href="/diepthao-assets/font.css"><link rel="stylesheet" href="/admin/admin.css?v=4"></head>
<body><main class="password-page"><header class="top"><h1><?=h($title)?></h1></header>
<?php if (is_array($message)): ?><p class="notice <?=$message[1] ? '' : 'problem'?>" role="status"><?=h($message[0])?></p><?php endif; ?>
<form class="panel password-form" method="post" action="/khoi-phuc.php">
    <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>">
    <input type="hidden" name="action" value="<?=$link ? 'confirm' : 'request'?>">
    <?php if ($verify): ?>
    <p>Xác nhận địa chỉ <strong><?=h($link['email'])?></strong> để dùng cho việc khôi phục mật khẩu.</p>
    <button>Xác nhận email</button>
    <?php elseif ($link): ?>
    <div class="password-fields">
        <label>Mật khẩu mới<input type="password" name="password" autocomplete="new-password" minlength="15" maxlength="72" required><small>Ít nhất 15 ký tự.</small></label>
        <label>Nhập lại mật khẩu<input type="password" name="repeat" autocomplete="new-password" minlength="15" maxlength="72" required></label>
    </div>
    <?php if ($link['generation'] !== null): ?><label>Mã xác thực hoặc mã dự phòng<input name="code" autocomplete="one-time-code" maxlength="24" required></label><?php endif; ?>
    <button>Lưu mật khẩu mới</button>
    <?php else: ?>
    <label>Tên đăng nhập<input name="username" autocomplete="username" maxlength="64" required></label>
    <label>Email đã xác minh<input name="email" type="email" autocomplete="email" maxlength="254" required></label>
    <button>Gửi liên kết khôi phục</button>
    <?php endif; ?>
</form>
<a href="/login">Về trang đăng nhập</a>
</main></body></html>
