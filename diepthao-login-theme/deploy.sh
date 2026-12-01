#!/usr/bin/env bash
set -euo pipefail
umask 077

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
app="$HOME/nghi-id-ssp"
web="$HOME/id.diepthao.net"
private="$app/private-data"
module="$app/modules/diepthao"
assets="$web/diepthao-assets"
backup=$(mktemp -d "$private/theme-backup.XXXXXX")

if test -e "$module"; then
    for file in "$src/theme/"*.twig; do cmp -s "$file" "$module/themes/brand/default/$(basename "$file")"; done
fi
if test -e "$assets"; then
    for file in "$src/assets/"*; do cmp -s "$file" "$assets/$(basename "$file")"; done
fi
if test -e "$web/diepthao-login.php"; then
    cmp -s "$src/login.php" "$web/diepthao-login.php"
fi
install -m 600 "$app/config/config.php" "$backup/config.php"
install -m 600 "$app/public/nghi.php" "$backup/nghi.php"
install -m 600 "$web/.htaccess" "$backup/htaccess"
install -d -m 700 "$module/themes/brand/default"
install -m 600 "$src/theme/"*.twig "$module/themes/brand/default/"
install -d -m 755 "$assets"
install -m 644 "$src/assets/"* "$assets/"
install -m 644 "$src/login.php" "$web/diepthao-login.php"

python3 - "$app" "$web" "$backup" <<'PY'
from pathlib import Path
import sys

app, web, backup = map(Path, sys.argv[1:])
config = (backup / 'config.php').read_text()
old_front = "'frontpage.redirect' => 'https://id.diepthao.net/nghi.php',"
new_front = (
    "'frontpage.redirect' => 'https://id.diepthao.net/login',\n"
    "    'theme.use' => 'diepthao:brand',\n"
    "    'theme.header' => 'DIEPTHAO',"
)
if config.count(old_front) != 1 or config.count("'oidc' => true") != 1:
    raise SystemExit('Unexpected existing SimpleSAMLphp configuration.')
config = config.replace(old_front, new_front).replace("'oidc' => true", "'oidc' => true, 'diepthao' => true")
config = config.replace("'language.available' => ['vi', 'en']", "'language.available' => ['vi']")
(app / 'config/.diepthao-config.php').write_text(config)

rules = (backup / 'htaccess').read_text()
marker = 'RewriteEngine On\n'
if rules.count(marker) < 1 or 'diepthao-login.php' in rules:
    raise SystemExit('Unexpected existing routing.')
rules = rules.replace(marker, marker + 'RewriteRule ^login/?$ diepthao-login.php [L]\n', 1)
(web / '.diepthao-htaccess').write_text(rules)

portal = (backup / 'nghi.php').read_text()
portal = portal.replace('Tài khoản Nghi ID', 'Tài khoản DIEPTHAO').replace('<h1>Nghi ID</h1>', '<h1>DIEPTHAO</h1>')
portal = portal.replace('</title>', '</title><link rel="stylesheet" href="/diepthao-assets/font.css">')
portal = portal.replace("style-src 'unsafe-inline';", "style-src 'self' 'unsafe-inline'; font-src 'self';")
portal = portal.replace("16px system-ui,sans-serif", "16px 'Be Vietnam Pro',system-ui,sans-serif")
(app / 'public/.diepthao-nghi.php').write_text(portal)
PY

php -l "$web/diepthao-login.php"
php -l "$app/config/.diepthao-config.php"
php -l "$app/public/.diepthao-nghi.php"
chmod 644 "$web/.diepthao-htaccess" "$app/public/.diepthao-nghi.php"
mv -T "$web/.diepthao-htaccess" "$web/.htaccess"
mv -T "$app/public/.diepthao-nghi.php" "$app/public/nghi.php"
mv -T "$app/config/.diepthao-config.php" "$app/config/config.php"

jar=$(mktemp "$private/theme-cookies.XXXXXX")
page=$(mktemp "$private/theme-preview.XXXXXX")
trap 'rm -f -- "$jar" "$page"' EXIT
if ! curl -fsSL --max-time 15 -c "$jar" -b "$jar" -H 'Accept-Language: vi' https://id.diepthao.net/nghi.php -o "$page" ||
    ! grep -q 'DIEPTHAO' "$page" || ! grep -q '/diepthao-assets/theme.css' "$page"; then
    install -m 600 "$backup/config.php" "$app/config/config.php"
    install -m 644 "$backup/htaccess" "$web/.htaccess"
    install -m 644 "$backup/nghi.php" "$app/public/nghi.php"
    printf 'Theme verification failed; previous site restored. Backup: %s\n' "$backup" >&2
    exit 1
fi
printf 'DIEPTHAO_THEME_READY %s\n' "$backup"
