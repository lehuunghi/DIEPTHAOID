<?php
declare(strict_types=1);

$app = dirname(__DIR__) . '/nghi-id-ssp';
require $app . '/public/_include.php';
require $app . '/admin-panel/Store.php';
require $app . '/admin-panel/Account.php';

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");

$url = 'https://id.diepthao.net/manager.php';
$auth = new SimpleSAML\Auth\Simple('nghi-users');
$auth->requireAuth(['ReturnTo' => $url, 'KeepPost' => false]);
$attributes = $auth->getAttributes();
$uid = $attributes['uid'][0] ?? null;
$store = new NghiAdminStore($app . '/private-data/nghi.sqlite');
$account = new DiepthaoAccount($store, $app . '/private-data/mfa.key');
$profile = is_string($uid) ? $account->profile($uid) : false;
if (!$profile) {
    http_response_code(403);
    exit('Tài khoản hiện không thể truy cập.');
}
if (!$account->verified($profile, $attributes)) {
    header('Location: ' . $auth->getLogoutURL($url), true, 303);
    exit;
}
SimpleSAML\Module\diepthao\Auth\Source\PasswordSource::watchLogout($attributes);

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function formStart(string $csrf, string $action): void
{
    echo '<input type="hidden" name="csrf" value="' . h($csrf) . '">',
         '<input type="hidden" name="action" value="' . h($action) . '">';
}

function currentPassword(): void
{
    echo '<label>Mật khẩu hiện tại<input type="password" name="current" autocomplete="current-password" required></label>';
}

$session = SimpleSAML\Session::getSessionFromRequest();
$scope = 'diepthao-manager-' . $uid;
$csrf = $session->getData($scope, 'csrf');
if (!is_string($csrf)) {
    $csrf = bin2hex(random_bytes(32));
    $session->setData($scope, 'csrf', $csrf, SimpleSAML\Session::DATA_TIMEOUT_SESSION_END);
}

$codes = [];
$pending = $session->getData($scope, 'setup');
$verifiedEmail = $account->security->verifiedEmail($uid);
$currentSid = $attributes['diepthao_device_session'][0] ?? null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($csrf, NghiAdminStore::field($_POST, 'csrf'))) {
        http_response_code(403);
        exit('Phiên thao tác đã hết hạn. Hãy tải lại trang.');
    }
    $action = NghiAdminStore::field($_POST, 'action');
    $anchor = match ($action) { 'profile', 'verify_email' => '#ho-so', 'revoke_one' => '#phien', default => '#bao-mat' };
    $bucket = 'account:' . $uid;
    $ok = false;
    try {
        if (!$account->countAttempt($bucket, 300, 8)) {
            throw new DomainException('Bạn đã thử quá nhiều lần. Hãy thử lại sau 5 phút.');
        }
        if (!$account->verifyPassword($uid, $_POST['current'] ?? null)) {
            throw new DomainException('Mật khẩu hiện tại chưa đúng.');
        }
        switch ($action) {
            case 'profile':
                $account->updateProfile($uid, $_POST);
                $message = 'Đã cập nhật hồ sơ.';
                $email = NghiAdminStore::field($_POST, 'email');
                if ($email !== ($profile['email'] ?? '')) {
                    $account->security->event($uid, 'email.changed', true, $verifiedEmail);
                    if ($email !== '' && $email !== $verifiedEmail) {
                        $account->security->issueEmailLink($uid, 'verify', $email);
                        $message = 'Đã lưu hồ sơ. Hãy mở email để xác minh địa chỉ mới.';
                    }
                }
                break;
            case 'verify_email':
                $email = $profile['email'] ?? '';
                if ($email === '' || $email === $verifiedEmail) {
                    throw new DomainException('Chưa có địa chỉ cần xác minh.');
                }
                $account->security->issueEmailLink($uid, 'verify', $email);
                $message = 'Yêu cầu gửi thư xác minh đã được ghi nhận.';
                break;
            case 'setup':
                if ($profile['generation'] !== null) {
                    throw new DomainException('2FA đã bật.');
                }
                if (!is_string($pending)) {
                    $session->setData($scope, 'setup', bin2hex(random_bytes(20)), 600);
                }
                $message = 'Hãy thêm khóa thiết lập vào ứng dụng xác thực rồi nhập mã 6 số.';
                break;
            case 'enable':
                if (!is_string($pending)) {
                    throw new DomainException('Thiết lập đã hết hạn. Vui lòng bắt đầu lại.');
                }
                $codes = $account->enableMfa($uid, hex2bin($pending), NghiAdminStore::field($_POST, 'code'));
                $session->setData($scope, 'setup', null, 1);
                $message = 'Đã bật xác thực hai lớp.';
                break;
            case 'disable':
                if ($profile['generation'] === null) {
                    throw new DomainException('2FA đã tắt.');
                }
                $account->disableMfa($uid, $profile['generation']);
                $message = 'Đã tắt xác thực hai lớp.';
                break;
            case 'revoke':
                $account->revokeSessions($uid);
                $message = 'Đã thu hồi toàn bộ phiên đăng nhập.';
                break;
            case 'revoke_one':
                $account->security->revokeSession($uid, NghiAdminStore::field($_POST, 'sid'));
                $message = 'Đã thu hồi phiên đăng nhập.';
                break;
            default:
                throw new DomainException('Thao tác không hợp lệ.');
        }
        $account->clearAttempts($bucket);
        $ok = true;
    } catch (DomainException $error) {
        $message = $error->getMessage();
    } catch (Throwable $error) {
        error_log('DIEPTHAO account update failed: ' . $error::class . ' (' . $error->getCode() . ')');
        $message = 'Không lưu được thay đổi. Vui lòng thử lại.';
    }
    if (!$codes) {
        $session->setData($scope, 'flash', ['message' => $message, 'ok' => $ok], 120);
        header('Location: /manager.php' . $anchor, true, 303);
        exit;
    }
}

$flash = $session->getData($scope, 'flash');
$session->setData($scope, 'flash', null, 1);
$logout = $auth->getLogoutURL('https://id.diepthao.net/login');
$history = $codes ? [] : $account->history($uid);
$devices = $codes ? [] : $account->security->sessions($uid);
$events = $codes ? [] : $account->security->events($uid);
$admin = $store->admin($uid);
$zone = new DateTimeZone('Asia/Ho_Chi_Minh');
?>
<!doctype html>
<html lang="vi">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Tài khoản DIEPTHAO</title>
    <link rel="stylesheet" href="/diepthao-assets/font.css">
    <link rel="stylesheet" href="/admin/admin.css?v=4">
</head>
<body><div class="layout">
<aside class="sidebar">
    <a class="brand" href="/manager.php">Tài khoản DIEPTHAO</a>
    <?php if (!$codes): ?>
    <nav aria-label="Tài khoản"><a href="#lich-su">Lịch sử đăng nhập</a><a href="#ho-so">Hồ sơ</a><a href="#bao-mat">Bảo mật</a><a href="#phien">Phiên đăng nhập</a><a href="#nhat-ky-bao-mat">Nhật ký bảo mật</a><a href="#tich-hop">Hướng dẫn tích hợp</a>
        <?php if ($admin): ?><a href="/admin/">Quản trị</a><?php endif; ?>
    </nav>
    <?php endif; ?>
    <div class="account"><strong><?=h($profile['display_name'])?></strong><small><?=h($profile['username'])?></small>
        <a href="<?=h($logout)?>">Đăng xuất</a></div>
</aside>
<main>
<?php if ($codes): ?>
    <header class="top"><h1>2FA đã bật</h1></header>
    <section class="panel"><h2>Mã dự phòng</h2>
        <p>Lưu các mã này ở nơi an toàn. Mỗi mã dùng một lần và chỉ hiện tại đây.</p>
        <ul class="recovery-grid"><?php foreach ($codes as $code): ?><li><code><?=h($code)?></code></li><?php endforeach; ?></ul>
        <p><a href="<?=h($auth->getLogoutURL($url))?>">Đăng xuất và đăng nhập lại với 2FA</a></p>
    </section>
<?php else: ?>
    <header class="top"><h1>Tài khoản của bạn</h1></header>
    <?php if (is_array($flash)): ?><p class="notice <?=$flash['ok'] ? '' : 'problem'?>" role="status"><?=h($flash['message'])?></p><?php endif; ?>
    <section class="panel" id="lich-su">
        <h2>Lịch sử đăng nhập</h2>
        <p class="muted">Hiển thị 50 lượt xác thực OIDC gần nhất theo giờ Việt Nam (UTC+7).</p>
        <div class="table"><table><thead><tr><th scope="col">Sản phẩm</th><th scope="col">Website</th><th scope="col">Thời gian</th></tr></thead><tbody>
        <?php foreach ($history as $row): $time = (new DateTimeImmutable('@' . $row['happened_at']))->setTimezone($zone); ?>
        <tr><td><?=h($row['product'])?></td><td><?=h($row['host'])?></td><td><time datetime="<?=h($time->format(DATE_ATOM))?>"><?=h($time->format('d/m/Y H:i:s'))?></time></td></tr>
        <?php endforeach; if (!$history): ?><tr><td colspan="3">Chưa ghi nhận lượt đăng nhập vào website nào.</td></tr><?php endif; ?>
        </tbody></table></div>
    </section>
    <section class="panel" id="ho-so"><h2>Hồ sơ</h2>
        <?php if ($verifiedEmail !== null): ?><p>Email khôi phục đã xác minh <strong><?=h($verifiedEmail)?></strong></p><?php endif; ?>
        <form class="form-grid" method="post"><?php formStart($csrf, 'profile'); ?>
            <label>Tên đăng nhập<input type="text" name="username" autocomplete="username" required minlength="3" maxlength="64" pattern="[a-z0-9][a-z0-9._\-]{2,63}" value="<?=h($profile['username'])?>"></label>
            <label>Email<input type="email" name="email" autocomplete="email" maxlength="254" value="<?=h($profile['email'] ?? '')?>"></label>
            <?php currentPassword(); ?><div class="full"><button>Lưu hồ sơ</button></div>
        </form>
        <?php if (($profile['email'] ?? '') !== '' && $profile['email'] !== $verifiedEmail): ?>
        <details class="nested"><summary>Gửi lại thư xác minh email</summary><form method="post" class="mini account-form">
            <?php formStart($csrf, 'verify_email'); currentPassword(); ?><button>Gửi thư xác minh</button>
        </form></details>
        <?php endif; ?>
    </section>
    <section class="panel" id="phien"><h2>Phiên đăng nhập</h2>
        <?php if ($currentSid === null): ?><p>Hãy đăng xuất và đăng nhập lại để đưa trình duyệt này vào danh sách.</p><?php endif; ?>
        <div class="table"><table><thead><tr><th scope="col">Trình duyệt</th><th scope="col">Bắt đầu</th><th scope="col">Hoạt động gần nhất tại DIEPTHAO</th><th scope="col">Thao tác</th></tr></thead><tbody>
        <?php foreach ($devices as $device): ?>
        <tr><td><?=h($device['agent'])?><?php if ($currentSid === $device['sid']): ?><small>Phiên hiện tại</small><?php endif; ?></td>
            <td><?=gmdate('d/m/Y H:i', $device['created_at'] + 25200)?></td><td><?=gmdate('d/m/Y H:i', $device['last_seen'] + 25200)?></td>
            <td><details><summary>Đăng xuất phiên này</summary><form method="post" class="mini">
                <?php formStart($csrf, 'revoke_one'); currentPassword(); ?>
                <input type="hidden" name="sid" value="<?=h($device['sid'])?>"><button>Thu hồi phiên</button>
            </form></details></td></tr>
        <?php endforeach; if (!$devices): ?><tr><td colspan="4">Chưa có phiên được theo dõi.</td></tr><?php endif; ?>
        </tbody></table></div>
    </section>
    <section class="panel" id="nhat-ky-bao-mat"><h2>Nhật ký bảo mật</h2>
        <p class="muted">20 sự kiện gần nhất theo giờ Việt Nam.</p>
        <div class="table"><table><thead><tr><th scope="col">Sự kiện</th><th scope="col">Trình duyệt</th><th scope="col">Thời gian</th></tr></thead><tbody>
        <?php foreach ($events as $row): ?>
        <tr><td><?=h(DiepthaoSecurity::EVENTS[$row['event']] ?? $row['event'])?></td><td><?=h($row['agent'])?></td><td><?=gmdate('d/m/Y H:i:s', $row['happened_at'] + 25200)?></td></tr>
        <?php endforeach; if (!$events): ?><tr><td colspan="3">Chưa ghi nhận sự kiện bảo mật.</td></tr><?php endif; ?>
        </tbody></table></div>
    </section>
    <section class="panel" id="bao-mat"><h2>Bảo mật</h2>
        <?php if ($admin && $profile['generation'] === null): ?>
        <p class="notice">Bật 2FA rồi đăng nhập lại để truy cập trang quản trị.</p>
        <?php endif; ?>
        <p><a href="/doi-mat-khau/">Đổi mật khẩu</a></p>
        <details><summary>Đăng xuất khỏi mọi phiên</summary><form method="post" class="mini account-form">
            <p>Các sản phẩm có kiểm tra phiên với DIEPTHAO ID sẽ yêu cầu đăng nhập lại.</p>
            <?php formStart($csrf, 'revoke'); currentPassword(); ?><button class="secondary">Thu hồi tất cả phiên</button>
        </form></details>
        <h3>Xác thực hai lớp (2FA)</h3>
        <?php if ($profile['generation'] !== null): ?>
        <p><span class="status on">Đang bật</span></p>
        <details><summary>Tắt 2FA</summary><form method="post" class="mini account-form">
            <?php formStart($csrf, 'disable'); currentPassword(); ?><button class="secondary">Tắt 2FA</button>
        </form></details>
        <?php elseif (is_string($pending)): ?>
        <p>Trong ứng dụng xác thực, chọn thêm bằng khóa thiết lập. Chọn mã theo thời gian và đặt tên DIEPTHAO.</p>
        <p><code class="setup-key"><?=h(DiepthaoAccount::setupKey(hex2bin($pending)))?></code></p>
        <form method="post" class="mini account-form">
            <?php formStart($csrf, 'enable'); currentPassword(); ?>
            <label>Mã xác thực<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>
            <button>Xác nhận bật 2FA</button>
        </form>
        <?php else: ?>
        <p><span class="status">Chưa bật</span></p>
        <details><summary>Thiết lập 2FA</summary><form method="post" class="mini account-form">
            <?php formStart($csrf, 'setup'); currentPassword(); ?><button>Tiếp tục thiết lập</button>
        </form></details>
        <?php endif; ?>
    </section>
<?php endif; ?>
    <?php if (!$codes) require $app . '/admin-panel/integration-guide.php'; ?>
</main></div></body></html>
