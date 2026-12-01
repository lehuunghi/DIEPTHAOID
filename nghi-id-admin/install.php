<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require __DIR__ . '/Store.php';

$store = new NghiAdminStore(dirname(__DIR__) . '/private-data/nghi.sqlite');
$store->initialize();
if (($argv[1] ?? '') === '--grant-admin' && isset($argv[2])) {
    $user = $store->query('SELECT uid, username FROM nghi_users WHERE username = ? AND enabled = 1', [$argv[2]])->fetch();
    if (!$user) {
        fwrite(STDERR, "Không tìm thấy tài khoản đang hoạt động.\n");
        exit(1);
    }
    $store->db->beginTransaction();
    if ($store->query('INSERT OR IGNORE INTO nghi_admin (uid, granted_at) VALUES (?, ?)',
        [$user['uid'], gmdate('Y-m-d H:i:s')])->rowCount()) {
        $store->audit('cPanel CLI', 'admin.grant', $user['username']);
    }
    $store->db->commit();
    echo 'Đã xác minh quyền quản trị cho ', $user['username'], PHP_EOL;
} else {
    echo "Đã chuẩn bị bảng quản trị.\n";
}
