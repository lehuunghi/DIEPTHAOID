<?php
declare(strict_types=1);

use Jumbojett\OpenIDConnectClient;

$config = require __DIR__ . '/config.php';
$issuer = $config['issuer'];
$site = $config['site'];

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self' https://id.diepthao.net; frame-ancestors 'none'; base-uri 'none'");

if (($_SERVER['HTTPS'] ?? '') !== 'on') {
    header('Location: ' . $site . '/', true, 302);
    exit;
}

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_name('__Host-NghiIdDemo');
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
if (isset($_SESSION['account']) && $_SESSION['account']['expires'] <= time()) {
    unset($_SESSION['account']);
}

function go(string $path): never
{
    header('Location: ' . $path, true, 303);
    exit;
}

function escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function makeClient(array $config): OpenIDConnectClient
{
    require_once __DIR__ . '/vendor/autoload.php';
    $client = new OpenIDConnectClient($config['issuer'], $config['client_id'], $config['client_secret'], $config['issuer']);
    $client->setRedirectURL($config['site'] . '/callback.php');
    $client->setCodeChallengeMethod('S256');
    $client->addScope(['profile']);
    return $client;
}

function accountSessionStatus(string $issuer, array $account): int
{
    if (!is_string($account['access_token'] ?? null) || !is_string($account['sub'] ?? null)) {
        return 401;
    }
    $request = curl_init($issuer . '/module.php/oidc/userinfo');
    curl_setopt_array($request, [
        CURLOPT_HTTPHEADER => ['Accept: application/json', 'Authorization: Bearer ' . $account['access_token']],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 2,
        CURLOPT_TIMEOUT => 5,
    ]);
    $body = curl_exec($request);
    $status = (int) curl_getinfo($request, CURLINFO_RESPONSE_CODE);
    if ($status === 401 || $status === 403) {
        return 401;
    }
    if ($status !== 200 || !is_string($body)) {
        return 503;
    }
    $claims = json_decode($body, true);
    return is_string($claims['sub'] ?? null) && hash_equals($account['sub'], $claims['sub']) ? 200 : 401;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if (!in_array($method, ['GET', 'HEAD', 'POST'], true)) {
    header('Allow: GET, HEAD, POST');
    http_response_code(405);
    exit;
}

if ($method === 'POST') {
    $csrf = $_POST['csrf'] ?? '';
    if ($route !== 'home' || !is_string($csrf) || !hash_equals($_SESSION['csrf'], $csrf)) {
        http_response_code(403);
        exit('Phiên đã hết hạn. Hãy quay lại trang thử đăng nhập.');
    }
    if (($_POST['action'] ?? '') === 'logout') {
        unset($_SESSION['account'], $_SESSION['login_started']);
        session_regenerate_id(true);
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
        go('/');
    }
    if (($_POST['action'] ?? '') !== 'login') {
        http_response_code(400);
        exit('Thao tác không hợp lệ.');
    }
    try {
        $_SESSION['login_started'] = time();
        makeClient($config)->authenticate();
    } catch (Throwable $error) {
        unset($_SESSION['login_started']);
        error_log('Nghi ID demo could not start authentication: ' . $error::class
            . ' ' . basename($error->getFile()) . ':' . $error->getLine());
        $_SESSION['notice'] = 'Chưa thể kết nối với Nghi ID. Hãy thử lại.';
        go('/');
    }
    go('/');
}

if ($route === 'callback') {
    try {
        $started = $_SESSION['login_started'] ?? 0;
        unset($_SESSION['login_started']);
        if ($started < time() - 600 || !is_string($_GET['state'] ?? null)
            || !is_string($_GET['code'] ?? null) || $_GET['code'] === '') {
            throw new RuntimeException('Invalid or expired callback');
        }
        $client = makeClient($config);
        if (!$client->authenticate()) {
            throw new RuntimeException('OIDC authentication failed');
        }
        $sub = $client->getVerifiedClaims('sub');
        if (!is_string($sub) || $sub === '' || $client->getVerifiedClaims('iss') !== $issuer) {
            throw new RuntimeException('Verified identity is missing');
        }
        $displayName = $client->getVerifiedClaims('name') ?? $client->getVerifiedClaims('preferred_username');
        session_regenerate_id(true);
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
        $_SESSION['account'] = [
            'name' => is_string($displayName) && $displayName !== '' ? $displayName : 'Tài khoản Nghi ID',
            'expires' => time() + 1800,
            'sub' => $sub,
            'access_token' => $client->getAccessToken(),
        ];
        go('/san-pham.php');
    } catch (Throwable $error) {
        error_log('Nghi ID demo callback failed: ' . $error::class);
        $_SESSION['notice'] = 'Đăng nhập chưa hoàn tất. Hãy bắt đầu lại từ trang thử.';
        go('/');
    }
}

$account = $_SESSION['account'] ?? null;
if ($route === 'product' && $account) {
    $status = accountSessionStatus($issuer, $account);
    if ($status === 503) {
        http_response_code(503);
        exit('Đang không kiểm tra được phiên đăng nhập với DIEPTHAO ID. Hãy thử lại.');
    }
    if ($status === 401) {
        unset($_SESSION['account']);
        $_SESSION['notice'] = 'Phiên đăng nhập đã kết thúc. Hãy đăng nhập lại.';
        go('/');
    }
}
if ($route === 'product' && !$account) {
    go('/');
}
$notice = $_SESSION['notice'] ?? null;
unset($_SESSION['notice']);
$product = $route === 'product';
$title = $product ? 'Đăng nhập thành công' : 'Thử đăng nhập bằng Nghi ID';
?>
<!doctype html>
<html lang="vi">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?=escape($title)?></title>
    <link rel="stylesheet" href="/demo.css">
</head>
<body>
    <main class="card">
        <a href="/" class="brand"><span class="mark" aria-hidden="true">N</span> Nghi ID Demo</a>
        <h1><?=escape($title)?></h1>
        <?php if (is_string($notice)): ?><p class="notice" role="alert"><?=escape($notice)?></p><?php endif; ?>
        <?php if ($product): ?>
            <p>Xin chào <strong><?=escape($account['name'])?></strong>. Nghi ID đã đưa bạn trở về trang sản phẩm mẫu.</p>
            <form action="/" method="post">
                <input type="hidden" name="csrf" value="<?=escape($_SESSION['csrf'])?>">
                <button name="action" value="logout" class="secondary">Đăng xuất khỏi bản mẫu</button>
            </form>
            <p class="fine">Phiên Nghi ID có thể vẫn hoạt động. Bạn có thể đăng nhập lại để thử đăng nhập một lần.</p>
        <?php elseif ($account): ?>
            <p>Bạn đang đăng nhập vào bản mẫu.</p>
            <a class="button" href="/san-pham.php">Mở trang sản phẩm</a>
        <?php else: ?>
            <p>Bạn sẽ được chuyển sang Nghi ID để đăng nhập, sau đó quay lại trang sản phẩm mẫu tại địa chỉ này.</p>
            <form action="/" method="post">
                <input type="hidden" name="csrf" value="<?=escape($_SESSION['csrf'])?>">
                <button name="action" value="login">Đăng nhập bằng Nghi ID</button>
            </form>
        <?php endif; ?>
    </main>
</body>
</html>
