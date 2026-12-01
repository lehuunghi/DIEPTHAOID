#!/usr/bin/env bash
set -euo pipefail
umask 077

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
app="$HOME/nghi-id-ssp"
web="$HOME/id.diepthao.net"
private="$app/admin-panel"
public="$web/admin"

test -r "$app/public/_include.php"
test -r "$app/private-data/nghi.sqlite"
test -r "$web/.htaccess"
test ! -e "$private"
test ! -e "$public"

install -d -m 700 "$private"
for source in Store.php index.php install.php; do
    install -m 600 "$src/$source" "$private/$source"
    php -l "$private/$source"
done
php "$private/install.php"

stage=$(mktemp -d "$web/.admin-setup.XXXXXX")
trap 'rm -f -- "$stage/index.php" "$stage/admin.css"; rmdir -- "$stage" 2>/dev/null || true' EXIT
chmod 755 "$stage"
cat > "$stage/index.php" <<'PHP'
<?php
declare(strict_types=1);
$app = dirname(__DIR__, 2) . '/nghi-id-ssp';
if (!is_file($app . '/private-data/admin-enabled')) {
    http_response_code(404);
    exit;
}
require $app . '/admin-panel/index.php';
PHP
chmod 644 "$stage/index.php"
install -m 644 "$src/admin.css" "$stage/admin.css"
php -l "$stage/index.php"
mv -T "$stage" "$public"
printf 'Đã cài giao diện quản trị ở chế độ chờ kích hoạt.\n'
