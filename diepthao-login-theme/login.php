<?php
declare(strict_types=1);

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'");
?>
<!doctype html>
<html lang="vi">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Đăng nhập · DIEPTHAO</title>
    <link rel="stylesheet" href="/diepthao-assets/font.css">
    <link rel="stylesheet" href="/diepthao-assets/theme.css?v=4">
    <link rel="icon" href="/diepthao-assets/icon.png" type="image/png">
    <script src="/diepthao-assets/login.js?v=4" defer></script>
</head>
<body id="diepthao-login">
    <main class="diepthao-bridge">
        <h1>Đăng nhập</h1>
        <a class="diepthao-button" href="/manager.php">Tiếp tục</a>
    </main>
</body>
</html>
