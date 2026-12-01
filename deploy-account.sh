#!/usr/bin/env bash
set -euo pipefail
umask 077

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
app="$HOME/nghi-id-ssp"
web="$HOME/id.diepthao.net"
private="$app/private-data"
stage=$(mktemp -d "$private/account-stage.XXXXXX")
backup=$(mktemp -d "$private/account-backup.XXXXXX")

python3 - "$app" "$stage" <<'PY'
from pathlib import Path
import re
import sys

app, stage = map(Path, sys.argv[1:])

def replace_once(value, before, after):
    if value.count(before) != 1:
        raise SystemExit('Unexpected source structure: ' + before)
    return value.replace(before, after, 1)

auth = (app / 'config/authsources.php').read_text()
if "'diepthao:PasswordSource'" not in auth:
    auth = replace_once(auth, "'sqlauth:SQL2'", "'diepthao:PasswordSource'")
(stage / 'authsources.php').write_text(auth)

oidc = (app / 'config/module_oidc.php').read_text()
if 'diepthao:RecordSignIn' not in oidc:
    oidc = replace_once(oidc, '// Add authproc filters here', "990 => ['class' => 'diepthao:RecordSignIn'],")
(stage / 'module_oidc.php').write_text(oidc)

template = (app / 'modules/core/templates/loginuserpass.twig').read_text()
template, count = re.subn(r'<br\s*/?><br\s*/?>\s*<div class="pure-form-message">.*?</div>', '', template, flags=re.S)
if count != 1:
    raise SystemExit('Unexpected login help markup')
submit = '<div class="pure-control-group center login-form-submit">'
field = '''<details class="login-mfa">
                <summary>Mã xác thực hai lớp (nếu đã bật)</summary>
                <div class="pure-control-group">
                    <label for="diepthao-code">Mã xác thực hoặc mã dự phòng</label>
                    <input id="diepthao-code" name="diepthao_code" type="text" maxlength="24"
                           autocomplete="one-time-code" autocapitalize="off" spellcheck="false">
                </div>
            </details>
            '''
template = replace_once(template, submit, field + submit)
(stage / 'loginuserpass.twig').write_text(replace_once(template, '</form>', '</form>\n        <p><a href="/khoi-phuc.php">Khôi phục mật khẩu</a></p>'))
(stage / 'old-route.php').write_text("<?php\nheader('Location: /manager.php', true, 302);\nexit;\n")
PY

php -r 'foreach (["pdo_sqlite", "sodium"] as $name) if (!extension_loaded($name)) exit(1);'
php -r '$file=$argv[1]; if (!file_exists($file)) { $fp=fopen($file, "xb"); if (!$fp || fwrite($fp, random_bytes(32)) !== 32) exit(1); fclose($fp); } if (filesize($file) !== 32) exit(1);' "$private/mfa.key"
chmod 600 "$private/mfa.key"
php -r 'require $argv[1]."/nghi-id-admin/Store.php"; require $argv[1]."/nghi-id-admin/Account.php"; $a=new DiepthaoAccount(new NghiAdminStore($argv[2]."/nghi.sqlite"),$argv[2]."/mfa.key"); $a->migrate();' "$src" "$private"

sources=(
    "$src/nghi-id-admin/Security.php" "$src/nghi-id-admin/Store.php" "$src/nghi-id-admin/Account.php" "$src/nghi-id-admin/index.php"
    "$src/nghi-id-admin/admin.css" "$src/nghi-id-admin/manager.php" "$src/nghi-id-admin/change-password.php"
    "$src/diepthao-login-theme/login.php" "$src/diepthao-login-theme/assets/theme.css" "$src/diepthao-login-theme/assets/login.js"
    "$src/diepthao-login-theme/theme/_head.twig" "$src/diepthao-login-theme/theme/_header.twig" "$stage/loginuserpass.twig"
    "$src/nghi-id-admin/PasswordSource.php" "$src/nghi-id-admin/RecordSignIn.php"
    "$stage/authsources.php" "$stage/module_oidc.php" "$stage/old-route.php"
    "$src/nghi-id-admin/integration-guide.php" "$src/nghi-id-admin/recovery.php"
    "$src/nghi-id-admin/deliver-security-mail.php"
)
module="$app/modules/diepthao"
dest=(
    "$app/admin-panel/Security.php" "$app/admin-panel/Store.php" "$app/admin-panel/Account.php" "$app/admin-panel/index.php"
    "$web/admin/admin.css" "$web/manager.php" "$web/doi-mat-khau/index.php"
    "$web/diepthao-login.php" "$web/diepthao-assets/theme.css" "$web/diepthao-assets/login.js"
    "$module/themes/brand/default/_head.twig" "$module/themes/brand/default/_header.twig" "$module/themes/brand/core/loginuserpass.twig"
    "$module/src/Auth/Source/PasswordSource.php" "$module/src/Auth/Process/RecordSignIn.php"
    "$app/config/authsources.php" "$app/config/module_oidc.php" "$web/nghi.php"
    "$app/admin-panel/integration-guide.php" "$web/khoi-phuc.php" "$app/admin-panel/deliver-security-mail.php"
)
modes=(600 600 600 600 644 644 644 644 644 644 600 600 600 600 600 600 600 644 600 644 600)

install -d -m 755 "$web/doi-mat-khau"
install -d -m 700 "$module/themes/brand/core" "$module/src/Auth/Source" "$module/src/Auth/Process"
for i in "${!sources[@]}"; do
    case "${sources[$i]}" in *.php) php -l "${sources[$i]}" >/dev/null ;; esac
    if [[ -f ${dest[$i]} ]]; then
        install -m 600 "${dest[$i]}" "$backup/$i"
    fi
    printf '%s %s %s\n' "$i" "${modes[$i]}" "${dest[$i]}" >> "$backup/manifest"
done

published=0
rollback() {
    while read -r i mode target; do
        if [[ -f $backup/$i ]]; then
            install -m "$mode" "$backup/$i" "$target"
        else
            rm -f -- "$target"
        fi
    done < "$backup/manifest"
}
finish() {
    status=$?
    if (( status != 0 && published )); then
        rollback
        printf 'Deployment reverted. Backup: %s\n' "$backup" >&2
    fi
}
trap finish EXIT
for i in "${!sources[@]}"; do
    published=1
    temp=$(mktemp "${dest[$i]}.XXXXXXXX")
    install -m "${modes[$i]}" "${sources[$i]}" "$temp"
    mv -T "$temp" "${dest[$i]}"
done

php -r 'require $argv[1]."/public/_include.php"; $source=SimpleSAML\Auth\Source::getById("nghi-users"); if (!$source instanceof SimpleSAML\Module\diepthao\Auth\Source\PasswordSource || !class_exists(SimpleSAML\Module\diepthao\Auth\Process\RecordSignIn::class)) exit(1);' "$app"
jar="$stage/cookies"
page="$stage/login.html"
curl -fsSL --max-time 20 -c "$jar" -b "$jar" https://id.diepthao.net/manager.php -o "$page"
grep -q 'id="submit_button"' "$page"
grep -q 'name="diepthao_code"' "$page"
if grep -qE 'id="logo"|class="pure-form-message"' "$page"; then
    printf 'Unexpected login form content.\n' >&2
    exit 1
fi
rm -f -- "$jar" "$page"
printf 'DIEPTHAO_ACCOUNT_READY %s\n' "$backup"
