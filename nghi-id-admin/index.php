<?php
declare(strict_types=1);

require dirname(__DIR__) . '/public/_include.php';
require __DIR__ . '/Store.php';
require __DIR__ . '/Account.php';

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");

$base = '/admin/';
$issuer = 'https://id.diepthao.net';
$auth = new SimpleSAML\Auth\Simple('nghi-users');
$auth->requireAuth(['ReturnTo' => $issuer . $base, 'KeepPost' => false]);
$store = new NghiAdminStore(dirname(__DIR__) . '/private-data/nghi.sqlite');
$attributes = $auth->getAttributes();
$uid = $attributes['uid'][0] ?? null;
$admin = is_string($uid) ? $store->admin($uid) : false;
if (!$admin) {
    http_response_code(403);
    echo '<!doctype html><html lang="vi"><meta charset="utf-8"><title>Quyền truy cập</title>'
        . '<h1>Tài khoản chưa có quyền quản trị</h1><p><a href="/manager.php">Về tài khoản DIEPTHAO</a></p></html>';
    exit;
}
$account = new DiepthaoAccount($store, dirname(__DIR__) . '/private-data/mfa.key');
$profile = $account->profile($uid);
if (!$profile || !$account->verified($profile, $attributes)) {
    header('Location: ' . $auth->getLogoutURL($issuer . $base), true, 303);
    exit;
}
if ($profile['generation'] === null) {
    header('Location: /manager.php?require_2fa=1#bao-mat', true, 303);
    exit;
}
SimpleSAML\Module\diepthao\Auth\Source\PasswordSource::watchLogout($attributes);

function h(string|int|null $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function postFields(string $csrf, string $action, ?string $id = null): void
{
    echo '<input type="hidden" name="csrf" value="' . h($csrf) . '">';
    echo '<input type="hidden" name="action" value="' . h($action) . '">';
    if ($id !== null) {
        echo '<input type="hidden" name="id" value="' . h($id) . '">';
    }
}

function passwordInputs(): void
{
    echo '<div class="password-fields full">'
        . '<label>Mật khẩu<input name="password" type="password" autocomplete="new-password" required minlength="15" maxlength="72"><small>Ít nhất 15 ký tự.</small></label>'
        . '<label>Nhập lại mật khẩu<input name="repeat" type="password" autocomplete="new-password" required minlength="15" maxlength="72"></label></div>';
}

function urlLines(?string $value): string
{
    $urls = json_decode($value ?? '[]', true);
    return is_array($urls) ? implode("\n", $urls) : (is_string($urls) ? $urls : '');
}

$tabs = ['home' => 'Tổng quan', 'users' => 'Tài khoản', 'clients' => 'Sản phẩm OIDC',
    'audit' => 'Nhật ký', 'security' => 'Nhật ký bảo mật', 'integration' => 'Tích hợp'];
$labels = ['admin.grant' => 'Cấp quyền quản trị', 'user.create' => 'Thêm tài khoản',
    'user.update' => 'Sửa tài khoản', 'user.password' => 'Đặt lại mật khẩu', 'user.password.self' => 'Tự đổi mật khẩu',
    'user.toggle' => 'Đổi trạng thái tài khoản', 'client.create' => 'Đăng ký sản phẩm',
    'client.update' => 'Sửa cấu hình sản phẩm', 'client.toggle' => 'Đổi trạng thái sản phẩm',
    'client.rotate' => 'Đổi client secret'];
$view = NghiAdminStore::field($_GET, 'view');
$view = isset($tabs[$view]) ? $view : 'home';
$session = SimpleSAML\Session::getSessionFromRequest();
$csrf = $session->getData('nghi-admin', 'csrf');
if (!is_string($csrf)) {
    $csrf = bin2hex(random_bytes(32));
    $session->setData('nghi-admin', 'csrf', $csrf, SimpleSAML\Session::DATA_TIMEOUT_SESSION_END);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($csrf, NghiAdminStore::field($_POST, 'csrf'))) {
        http_response_code(403);
        exit('Phiên thao tác đã hết hạn. Hãy tải lại trang.');
    }
    $action = NghiAdminStore::field($_POST, 'action');
    try {
        $issued = $store->change($admin, $action, $_POST);
        $target = NghiAdminStore::field($_POST, 'id');
        if ($action === 'user.password') {
            $account->security->event($target, 'password.changed', true);
        } elseif ($action === 'user.toggle' && !$account->profile($target)) {
            $account->security->event($target, 'user.disabled', true);
        }
        $flash = ['message' => $labels[$action] . ' thành công.', 'issued' => $issued, 'ok' => true];
    } catch (DomainException $error) {
        $flash = ['message' => $error->getMessage(), 'ok' => false];
    } catch (Throwable $error) {
        error_log('Nghi ID admin operation failed: ' . $error::class . ' (' . $error->getCode() . ')');
        $flash = ['message' => 'Không lưu được thay đổi. Hãy thử lại.', 'ok' => false];
    }
    $session->setData('nghi-admin', 'flash', $flash, 120);
    header('Location: ' . $base . '?view=' . (str_starts_with($action, 'client.') ? 'clients' : 'users'), true, 303);
    exit;
}

$flash = $session->getData('nghi-admin', 'flash');
if ($flash !== null) {
    $session->setData('nghi-admin', 'flash', null, 1);
}
$search = substr(NghiAdminStore::field($_GET, 'q'), 0, 128);
$page = max(1, min(100000, filter_var($_GET['page'] ?? null, FILTER_VALIDATE_INT) ?: 1));
$offset = ($page - 1) * 20;
$rows = [];
if ($view === 'users') {
    $rows = $store->query(
        "SELECT u.uid, u.username, u.display_name, u.enabled, a.uid IS NOT NULL AS administrator
        FROM nghi_users u LEFT JOIN nghi_admin a ON u.uid = a.uid
        WHERE u.username LIKE ? OR u.display_name LIKE ? ORDER BY u.username LIMIT 21 OFFSET $offset",
        ["%$search%", "%$search%"]
    )->fetchAll();
} elseif ($view === 'clients') {
    $rows = $store->query(
        "SELECT id, name, description, redirect_uri, post_logout_redirect_uri, is_enabled, is_confidential, is_federated
        FROM oidc_client WHERE id LIKE ? OR name LIKE ? ORDER BY name LIMIT 21 OFFSET $offset",
        ["%$search%", "%$search%"]
    )->fetchAll();
} elseif ($view === 'audit') {
    $rows = $store->query(
        "SELECT happened_at, actor, action, target FROM nghi_admin_audit ORDER BY id DESC LIMIT 21 OFFSET $offset"
    )->fetchAll();
} elseif ($view === 'security') {
    $rows = $account->security->events(null, $offset);
}
$hasNext = count($rows) > 20;
$rows = array_slice($rows, 0, 20);
$logout = $auth->getLogoutURL($issuer . '/');
?>
<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?=h($tabs[$view])?> · Quản trị DIEPTHAO</title><link rel="stylesheet" href="/diepthao-assets/font.css"><link rel="stylesheet" href="/admin/admin.css?v=4"></head>
<body><div class="layout">
<aside class="sidebar">
    <a class="brand" href="/admin/">Quản trị DIEPTHAO</a>
    <nav aria-label="Quản trị">
    <?php foreach ($tabs as $key => $label): ?>
        <a href="?view=<?=h($key)?>" <?=$view === $key ? 'aria-current="page"' : ''?>><?=h($label)?></a>
    <?php endforeach; ?>
    </nav>
    <div class="account"><strong><?=h($admin['display_name'])?></strong><small><?=h($admin['username'])?></small>
        <a href="/doi-mat-khau/">Đổi mật khẩu</a><a href="<?=h($logout)?>">Đăng xuất</a></div>
</aside>
<main>
<header class="top"><h1><?=h($tabs[$view])?></h1><a href="/manager.php">Cổng tài khoản ↗</a></header>
<?php if (is_array($flash)): ?>
<section class="notice <?=$flash['ok'] ? '' : 'problem'?>" role="status">
    <strong><?=h($flash['message'])?></strong>
    <?php if (isset($flash['issued'])): ?>
    <label>Client ID<input readonly value="<?=h($flash['issued']['id'])?>"></label>
    <?php if (isset($flash['issued']['secret'])): ?>
    <label>Client secret<input readonly value="<?=h($flash['issued']['secret'])?>"></label>
    <p>Lưu secret vào cấu hình bí mật của máy chủ ứng dụng. Mã chỉ hiện tại đây một lần.</p>
    <?php endif; endif; ?>
</section>
<?php endif; ?>

<?php if ($view === 'home'): ?>
<div class="metrics">
    <?php foreach ([
        ['Tài khoản', 'SELECT count(*) FROM nghi_users', 'users'],
        ['Tài khoản đang hoạt động', 'SELECT count(*) FROM nghi_users WHERE enabled = 1', 'users'],
        ['Sản phẩm OIDC', 'SELECT count(*) FROM oidc_client', 'clients'],
        ['Sản phẩm đang hoạt động', 'SELECT count(*) FROM oidc_client WHERE is_enabled = 1', 'clients'],
    ] as [$label, $sql, $link]): ?>
    <a class="metric" href="?view=<?=h($link)?>"><span><?=h($label)?></span><strong><?=h($store->query($sql)->fetchColumn())?></strong></a>
    <?php endforeach; ?>
</div>
<section class="panel"><h2>Đưa sản phẩm vào sử dụng</h2>
    <ol class="steps"><li><a href="?view=users">Tạo tài khoản</a> cho người cần truy cập.</li>
    <li><a href="?view=clients">Đăng ký sản phẩm</a> bằng URL callback của ứng dụng.</li>
    <li><a href="?view=integration">Cấu hình OIDC</a> trên sản phẩm và kiểm tra đăng nhập.</li></ol>
</section>
<?php endif; ?>

<?php if ($view === 'users' || $view === 'clients'): ?>
<form class="search" method="get"><input type="hidden" name="view" value="<?=h($view)?>">
    <label class="sr" for="q">Tìm kiếm</label><input id="q" name="q" value="<?=h($search)?>" placeholder="<?=$view === 'users' ? 'Tìm tên đăng nhập hoặc tên hiển thị' : 'Tìm sản phẩm hoặc Client ID'?>">
    <button>Tìm kiếm</button>
    <?php if ($search !== ''): ?><a href="?view=<?=h($view)?>">Xóa bộ lọc</a><?php endif; ?>
</form>
<?php endif; ?>

<?php if ($view === 'users'): ?>
<details class="panel"><summary>Thêm tài khoản</summary>
    <form method="post" class="form-grid">
        <?php postFields($csrf, 'user.create'); ?>
        <label>Tên đăng nhập<input name="username" required minlength="3" maxlength="64" pattern="[a-z0-9][a-z0-9._\-]{2,63}" autocomplete="off"></label>
        <label>Tên hiển thị<input name="name" required maxlength="180"></label>
        <?php passwordInputs(); ?><div><button>Tạo tài khoản</button></div>
    </form>
</details>
<section class="panel"><h2>Danh sách tài khoản</h2>
<div class="table"><table><thead><tr><th>Tên đăng nhập</th><th>Tên hiển thị</th><th>Trạng thái</th><th>Thao tác</th></tr></thead><tbody>
<?php foreach ($rows as $row): ?>
<tr><td><strong><?=h($row['username'])?></strong><?=$row['administrator'] ? '<small>Quản trị viên</small>' : ''?></td>
<td><?=h($row['display_name'])?></td><td><span class="status <?=$row['enabled'] ? 'on' : ''?>"><?=$row['enabled'] ? 'Đang hoạt động' : 'Đã khóa'?></span></td>
<td><details><summary>Quản lý</summary>
    <form method="post" class="mini"><?php postFields($csrf, 'user.update', $row['uid']); ?>
        <label>Tên hiển thị<input name="name" required maxlength="180" value="<?=h($row['display_name'])?>"></label><button>Lưu tên</button>
    </form>
    <?php if (!$row['administrator']): ?>
    <details class="nested"><summary>Đặt lại mật khẩu</summary><form method="post" class="mini">
        <?php postFields($csrf, 'user.password', $row['uid']); passwordInputs(); ?><button>Lưu mật khẩu</button>
    </form></details>
    <form method="post" class="mini"><?php postFields($csrf, 'user.toggle', $row['uid']); ?>
        <button class="secondary"><?=$row['enabled'] ? 'Khóa tài khoản' : 'Mở khóa'?></button>
    </form>
    <?php endif; ?>
</details></td></tr>
<?php endforeach; if (!$rows): ?><tr><td colspan="4">Không tìm thấy tài khoản.</td></tr><?php endif; ?>
</tbody></table></div><p class="muted">Khóa tài khoản ngăn lần xác thực mới. Phiên đã cấp có thể còn hiệu lực tại ứng dụng.</p></section>
<?php endif; ?>

<?php if ($view === 'clients'): ?>
<details class="panel" id="dang-ky-san-pham"><summary>Đăng ký sản phẩm</summary>
    <form method="post" class="form-grid">
        <?php postFields($csrf, 'client.create'); ?>
        <label>Tên sản phẩm<input name="name" required maxlength="180"></label>
        <label>Kiểu ứng dụng<select name="kind"><option value="backend">Có máy chủ backend</option><option value="public">Ứng dụng công khai dùng PKCE</option></select></label>
        <label class="full">Mô tả<input name="description" maxlength="1000"></label>
        <label>URL callback HTTPS<textarea name="redirects" required rows="3" placeholder="https://app.example.com/auth/callback"></textarea><small>Mỗi dòng một URL chính xác.</small></label>
        <label>URL sau đăng xuất<textarea name="logout" rows="3" placeholder="https://app.example.com/"></textarea><small>Không bắt buộc.</small></label>
        <div><button>Đăng ký sản phẩm</button></div>
    </form>
</details>
<section class="panel"><h2>Danh sách sản phẩm</h2>
<div class="table"><table><thead><tr><th>Sản phẩm</th><th>Client ID</th><th>Trạng thái</th><th>Thao tác</th></tr></thead><tbody>
<?php foreach ($rows as $row): ?>
<tr><td><strong><?=h($row['name'])?></strong><small><?=$row['is_confidential'] ? 'Backend' : 'Công khai'?></small></td>
<td><code><?=h($row['id'])?></code></td><td><span class="status <?=$row['is_enabled'] ? 'on' : ''?>"><?=$row['is_enabled'] ? 'Đang bật' : 'Đã tắt'?></span></td>
<td><?php if ($row['is_federated']): ?>Quản lý qua liên kết định danh<?php else: ?>
<details><summary>Quản lý</summary>
    <form method="post" class="mini"><?php postFields($csrf, 'client.update', $row['id']); ?>
        <label>Tên sản phẩm<input name="name" required value="<?=h($row['name'])?>" maxlength="180"></label>
        <label>Mô tả<input name="description" value="<?=h($row['description'])?>" maxlength="1000"></label>
        <label>URL callback HTTPS<textarea name="redirects" required rows="3"><?=h(urlLines($row['redirect_uri']))?></textarea></label>
        <label>URL sau đăng xuất<textarea name="logout" rows="2"><?=h(urlLines($row['post_logout_redirect_uri']))?></textarea></label>
        <button>Lưu cấu hình</button>
    </form>
    <?php if ($row['is_confidential']): ?><details class="nested"><summary>Đổi client secret</summary>
        <form method="post" class="mini"><?php postFields($csrf, 'client.rotate', $row['id']); ?>
            <label class="check"><input type="checkbox" name="confirm" value="yes" required> Tôi sẽ cập nhật secret mới trên ứng dụng.</label>
            <button>Đổi secret</button>
        </form></details><?php endif; ?>
    <form method="post" class="mini"><?php postFields($csrf, 'client.toggle', $row['id']); ?><button class="secondary"><?=$row['is_enabled'] ? 'Tắt sản phẩm' : 'Bật sản phẩm'?></button></form>
</details><?php endif; ?></td></tr>
<?php endforeach; if (!$rows): ?><tr><td colspan="4">Chưa có sản phẩm phù hợp.</td></tr><?php endif; ?>
</tbody></table></div></section>
<?php endif; ?>

<?php if ($view === 'audit'): ?>
<section class="panel"><h2>Thao tác quản trị</h2>
<div class="table"><table><thead><tr><th>Thời gian (UTC)</th><th>Tài khoản</th><th>Thao tác</th><th>Đối tượng</th></tr></thead><tbody>
<?php foreach ($rows as $row): ?>
<tr><td><?=h($row['happened_at'])?></td><td><?=h($row['actor'])?></td><td><?=h($labels[$row['action']] ?? $row['action'])?></td><td><?=h($row['target'])?></td></tr>
<?php endforeach; if (!$rows): ?><tr><td colspan="4">Chưa có thao tác quản trị.</td></tr><?php endif; ?>
</tbody></table></div></section>
<?php endif; ?>

<?php if ($view === 'security'): ?>
<section class="panel"><h2>Các sự kiện xác thực và bảo vệ tài khoản</h2>
<div class="table"><table><thead><tr><th scope="col">Thời gian (UTC+7)</th><th scope="col">Tài khoản</th><th scope="col">Sự kiện</th><th scope="col">Trình duyệt</th></tr></thead><tbody>
<?php foreach ($rows as $row): ?>
<tr><td><?=gmdate('d/m/Y H:i:s', $row['happened_at'] + 25200)?></td><td><?=h($row['username'] ?? 'Không xác định')?></td><td><?=h(DiepthaoSecurity::EVENTS[$row['event']] ?? $row['event'])?></td><td><?=h($row['agent'])?></td></tr>
<?php endforeach; if (!$rows): ?><tr><td colspan="4">Chưa ghi nhận sự kiện bảo mật.</td></tr><?php endif; ?>
</tbody></table></div></section>
<?php endif; ?>

<?php if ($view === 'integration') require __DIR__ . '/integration-guide.php'; ?>

<?php if (in_array($view, ['users','clients','audit','security'], true) && ($page > 1 || $hasNext)): ?>
<nav class="pagination" aria-label="Phân trang">
<?php if ($page > 1): ?><a href="?<?=h(http_build_query(['view'=>$view,'q'=>$search,'page'=>$page-1]))?>">Trang trước</a><?php endif; ?>
<span>Trang <?=h($page)?></span>
<?php if ($hasNext): ?><a href="?<?=h(http_build_query(['view'=>$view,'q'=>$search,'page'=>$page+1]))?>">Trang sau</a><?php endif; ?>
</nav>
<?php endif; ?>
</main></div></body></html>
