#!/usr/bin/env bash
set -euo pipefail
umask 077

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
app="$HOME/nghi-id-ssp"
web="$HOME/id.diepthao.net"
data="$app/private-data"
module="$app/modules/diepthao"
oidc="$app/modules/oidc/src"
stage=$(mktemp -d "$data/workflows-stage.XXXXXX")
backup=$(mktemp -d "$data/workflows-backup.XXXXXX")

php -r 'require $argv[1]."/vendor/autoload.php"; if (Composer\InstalledVersions::getPrettyVersion("simplesamlphp/simplesamlphp-module-oidc") !== "v6.4.6") { fwrite(STDERR,"Review the session binding for the installed OIDC module.\n"); exit(1); }' "$app"

python3 - "$module" "$oidc" "$stage" <<'PY'
from pathlib import Path
import sys

module, oidc, stage = map(Path, sys.argv[1:])

def add_once(value, before, replacement):
    if replacement in value:
        return value
    if value.count(before) != 1:
        raise SystemExit('Unexpected source structure: ' + before.strip())
    return value.replace(before, replacement, 1)

grant = (oidc / 'Server/Grants/AuthCodeGrant.php').read_text()
persist = '                $this->authCodeRepository->persistNewAuthCode($authCode);'
bind = r'''                \SimpleSAML\Module\diepthao\Auth\Source\PasswordSource::bindOidcCode($userIdentifier, $authCode->getIdentifier());'''
(stage / 'AuthCodeGrant.php').write_text(add_once(grant, persist, bind + '\n' + persist))

authn = (oidc / 'Services/AuthenticationService.php').read_text()
claims = "        $claims = $state['Attributes'];"
public = "        unset($claims['diepthao_device_session'], $claims['diepthao_session'], $claims['diepthao_mfa']);"
(stage / 'AuthenticationService.php').write_text(add_once(authn, claims, claims + '\n' + public))

template = (module / 'themes/brand/core/loginuserpass.twig').read_text()
after = '</form>\n        <p><a href="/khoi-phuc.php">Khôi phục mật khẩu</a></p>'
(stage / 'loginuserpass.twig').write_text(add_once(template, '</form>', after))
PY

php -r 'require $argv[1]."/nghi-id-admin/Store.php"; require $argv[1]."/nghi-id-admin/Account.php"; $db=new NghiAdminStore($argv[2]."/nghi.sqlite"); $db->query("SELECT auth_code_id FROM oidc_access_token LIMIT 0"); $db->query("SELECT auth_code_id FROM oidc_refresh_token LIMIT 0"); (new DiepthaoAccount($db,$argv[2]."/mfa.key"))->migrate();' "$src" "$data"

sources=("$src/nghi-id-admin/Security.php" "$src/nghi-id-admin/Store.php" "$src/nghi-id-admin/Account.php"
    "$src/nghi-id-admin/PasswordSource.php" "$src/nghi-id-admin/index.php" "$src/nghi-id-admin/manager.php"
    "$src/nghi-id-admin/change-password.php" "$src/nghi-id-admin/recovery.php" "$src/nghi-id-admin/deliver-security-mail.php"
    "$stage/AuthCodeGrant.php" "$stage/AuthenticationService.php" "$stage/loginuserpass.twig")
targets=("$app/admin-panel/Security.php" "$app/admin-panel/Store.php" "$app/admin-panel/Account.php"
    "$module/src/Auth/Source/PasswordSource.php" "$app/admin-panel/index.php" "$web/manager.php"
    "$web/doi-mat-khau/index.php" "$web/khoi-phuc.php" "$app/admin-panel/deliver-security-mail.php"
    "$oidc/Server/Grants/AuthCodeGrant.php" "$oidc/Services/AuthenticationService.php" "$module/themes/brand/core/loginuserpass.twig")
modes=(600 600 600 600 600 644 644 644 600 600 600 600)

for i in "${!sources[@]}"; do
    case "${sources[$i]}" in *.php) php -l "${sources[$i]}" >/dev/null ;; esac
    test -d "$(dirname -- "${targets[$i]}")"
    if [[ -f ${targets[$i]} ]]; then cp -p -- "${targets[$i]}" "$backup/$i"; fi
    printf '%s %s\n' "$i" "${targets[$i]}" >> "$backup/manifest"
done

published=0
finish() {
    status=$?
    if (( status != 0 && published )); then
        while read -r i target; do
            if [[ -f $backup/$i ]]; then cp -p -- "$backup/$i" "$target"; else rm -f -- "$target"; fi
        done < "$backup/manifest"
        printf 'Workflow deployment reverted. Backup: %s\n' "$backup" >&2
    fi
}
trap finish EXIT
for i in "${!sources[@]}"; do
    published=1
    temp=$(mktemp "${targets[$i]}.XXXXXXXX")
    install -m "${modes[$i]}" "${sources[$i]}" "$temp"
    mv -T -- "$temp" "${targets[$i]}"
done

if [[ ! -f $data/security-mail.php ]]; then
    printf '%s\n' "<?php return ['from' => 'no-reply@diepthao.net'];" > "$data/security-mail.php"
fi

curl -fsS --max-time 15 "https://${web##*/}/khoi-phuc.php" -o "$stage/recovery.html"
grep -q 'name="action" value="request"' "$stage/recovery.html"
curl -fsSL --max-time 15 -c "$stage/cookies" -b "$stage/cookies" "https://${web##*/}/manager.php" -o "$stage/login.html"
grep -q 'href="/khoi-phuc.php"' "$stage/login.html"
rm -f -- "$stage/cookies" "$stage/recovery.html" "$stage/login.html"
printf 'DIEPTHAO_WORKFLOWS_READY %s\n' "$backup"
