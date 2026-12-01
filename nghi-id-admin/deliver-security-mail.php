<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}
require __DIR__ . '/Store.php';
require __DIR__ . '/Security.php';

$data = dirname(__DIR__) . '/private-data';
$settings = require $data . '/security-mail.php';
$from = $settings['from'] ?? '';
if (!is_string($from) || !filter_var($from, FILTER_VALIDATE_EMAIL) || !preg_match('/\A[a-z0-9][a-z0-9._+-]*@[a-z0-9.-]+\z/i', $from)) {
    throw new RuntimeException('Configure a valid security mail sender.');
}
$file = fopen($data . '/mail-worker.lock', 'c');
if (!$file || !flock($file, LOCK_EX | LOCK_NB)) {
    exit;
}
$security = new DiepthaoSecurity(new NghiAdminStore($data . '/nghi.sqlite'), $data . '/mfa.key');
$security->deliverMail(static function (string $email, string $subject, string $body) use ($from): bool {
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return true;
    }
    $headers = ['From' => $from, 'MIME-Version' => '1.0', 'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => 'base64', 'Auto-Submitted' => 'auto-generated'];
    return mail($email, '=?UTF-8?B?' . base64_encode($subject) . '?=', chunk_split(base64_encode($body)), $headers, '-f' . $from);
});
