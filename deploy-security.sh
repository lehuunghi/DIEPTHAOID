#!/usr/bin/env bash
set -euo pipefail
umask 077

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
app="$HOME/nghi-id-ssp"
web="$HOME/id.diepthao.net"
demo="$HOME/nghi-id-demo"
demo_web="$HOME/login-demo.diepthao.net"
oidc="$app/modules/oidc/src"
data="$app/private-data"
stage=$(mktemp -d "$data/security-stage.XXXXXX")
backup=$(mktemp -d "$data/security-backup.XXXXXX")

php -r 'require $argv[1]."/vendor/autoload.php"; if (Composer\InstalledVersions::getPrettyVersion("simplesamlphp/simplesamlphp-module-oidc") !== "v6.4.6") { fwrite(STDERR, "Review the OIDC policy patch for this installed module version.\n"); exit(1); }' "$app"

python3 - "$oidc" "$app" "$web" "$demo_web" "$stage" <<'PY'
from pathlib import Path
import sys

oidc, app, web, demo, stage = map(Path, sys.argv[1:])

def replace_once(value, before, after):
    if after and before not in value and value.count(after) == 1:
        return value
    if value.count(before) != 1:
        raise SystemExit('Unexpected OIDC source structure: ' + before.strip().splitlines()[0])
    return value.replace(before, after, 1)

factory = (oidc / 'Factories/AuthorizationServerFactory.php').read_text()
implicit = '''        $authorizationServer->enableGrantType(
            $this->implicitGrant,
            $this->moduleConfig->getAccessTokenDuration(),
        );'''
if implicit in factory:
    factory = replace_once(factory, implicit, '        // DIEPTHAO ID only issues tokens through the token endpoint.')
elif '// DIEPTHAO ID only issues tokens through the token endpoint.' not in factory:
    raise SystemExit('Unexpected OIDC grant factory')
(stage / 'AuthorizationServerFactory.php').write_text(factory)

rules = oidc / 'Server/RequestRules/Rules'
challenge = (rules / 'CodeChallengeRule.php').read_text()
start = challenge.index('        if ($codeChallenge === null) {')
end = challenge.index('        // Validate code_challenge', start)
challenge = challenge[:start] + '''        if ($codeChallenge === null) {
            throw OidcServerException::invalidRequest(
                ParamsEnum::CodeChallenge->value,
                'A PKCE code challenge is required.',
                null,
                $redirectUri,
                $state,
                $useFragmentInHttpErrorResponses,
            );
        }

''' + challenge[end:]
(stage / 'CodeChallengeRule.php').write_text(challenge)

method = (rules / 'CodeChallengeMethodRule.php').read_text()
start = method.index("        ) ?? '")
end = method.index('                null,', start)
method = method[:start] + '''        ) ?? '';

        if ($codeChallengeMethod !== 'S256') {
            throw OidcServerException::invalidRequest(
                'code_challenge_method',
                'PKCE code challenge method must be S256.',
''' + method[end:]
(stage / 'CodeChallengeMethodRule.php').write_text(method)

metadata = (oidc / 'Services/OpMetadataService.php').read_text()
metadata = replace_once(metadata, "['code', 'token', 'id_token', 'id_token token']", "['code']")
metadata = replace_once(metadata, "['plain', 'S256']", "['S256']")
(stage / 'OpMetadataService.php').write_text(metadata)

authn = (oidc / 'Services/AuthenticationService.php').read_text()
authn = replace_once(authn, '        if (! $authSimple->isAuthenticated()) {\n            $this->authenticate($oidcClient);',
    '''        if (! $authSimple->isAuthenticated() || (
            $this->authSourceId === 'nghi-users' &&
            !\\SimpleSAML\\Module\\diepthao\\Auth\\Source\\PasswordSource::sessionIsCurrent($authSimple->getAttributes())
        )) {
            $this->authenticate($oidcClient);''')
(stage / 'AuthenticationService.php').write_text(authn)

# Revocation writes directly to the SQLite tables used by the OIDC repositories.
cfg = (app / 'config/module_oidc.php').read_text()
import re
cfg, count = re.subn(r'^([ \t]*)ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER\s*=>\s*[^,\n]+,',
    r'\1ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => null,', cfg, flags=re.M)
if not count:
    cfg = replace_once(cfg, 'ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [',
        'ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => null,\n    ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [')
elif count != 1:
    raise SystemExit('Duplicate OIDC protocol cache configuration')
(stage / 'module_oidc.php').write_text(cfg)

marker = '# DIEPTHAO ID HTTPS policy'
for directory, filename in [(web, 'id.htaccess'), (demo, 'demo.htaccess')]:
    target = directory / '.htaccess'
    rules = target.read_text() if target.exists() else ''
    if marker not in rules:
        rules = rules.rstrip() + f'''\n\n{marker}
<IfModule mod_headers.c>
    Header always set Strict-Transport-Security "max-age=31536000" "expr=%{{HTTPS}} == 'on'"
</IfModule>
'''
    (stage / filename).write_text(rules)
PY

php -r 'require $argv[1]."/nghi-id-admin/Store.php"; require $argv[1]."/nghi-id-admin/Account.php"; $store=new NghiAdminStore($argv[2]."/nghi.sqlite"); foreach (["oidc_access_token" => "user_id, is_revoked", "oidc_auth_code" => "user_id, is_revoked", "oidc_refresh_token" => "access_token_id, is_revoked"] as $table=>$columns) { $store->query("SELECT $columns FROM $table LIMIT 0"); } (new DiepthaoAccount($store,$argv[2]."/mfa.key"))->migrate();' "$src" "$data"

sources=("$src/nghi-id-admin/Store.php" "$src/nghi-id-admin/Account.php" "$src/nghi-id-admin/PasswordSource.php"
    "$src/nghi-id-admin/index.php" "$src/nghi-id-admin/manager.php" "$src/nghi-id-admin/change-password.php"
    "$src/nghi-id-demo/app.php" "$stage/AuthorizationServerFactory.php" "$stage/CodeChallengeRule.php"
    "$stage/CodeChallengeMethodRule.php" "$stage/OpMetadataService.php" "$stage/AuthenticationService.php" "$stage/module_oidc.php"
    "$stage/id.htaccess" "$stage/demo.htaccess")
targets=("$app/admin-panel/Store.php" "$app/admin-panel/Account.php" "$app/modules/diepthao/src/Auth/Source/PasswordSource.php"
    "$app/admin-panel/index.php" "$web/manager.php" "$web/doi-mat-khau/index.php"
    "$demo/app.php" "$oidc/Factories/AuthorizationServerFactory.php" "$oidc/Server/RequestRules/Rules/CodeChallengeRule.php"
    "$oidc/Server/RequestRules/Rules/CodeChallengeMethodRule.php" "$oidc/Services/OpMetadataService.php" "$oidc/Services/AuthenticationService.php" "$app/config/module_oidc.php"
    "$web/.htaccess" "$demo_web/.htaccess")
modes=(600 600 600 600 644 644 600 600 600 600 600 600 600 644 644)

for i in "${!sources[@]}"; do
    case "${sources[$i]}" in *.php) php -l "${sources[$i]}" >/dev/null ;; esac
    test -d "$(dirname -- "${targets[$i]}")"
    if [[ -f ${targets[$i]} ]]; then
        cp -p -- "${targets[$i]}" "$backup/$i"
    fi
    printf '%s %s\n' "$i" "${targets[$i]}" >> "$backup/manifest"
done

published=0
finish() {
    status=$?
    if (( status != 0 && published )); then
        while read -r i target; do
            if [[ -f $backup/$i ]]; then
                cp -p -- "$backup/$i" "$target"
            else
                rm -f -- "$target"
            fi
        done < "$backup/manifest"
        printf 'Security deployment reverted. Backup: %s\n' "$backup" >&2
    fi
}
trap finish EXIT
for i in "${!sources[@]}"; do
    published=1
    temp=$(mktemp "${targets[$i]}.XXXXXXXX")
    install -m "${modes[$i]}" "${sources[$i]}" "$temp"
    mv -T -- "$temp" "${targets[$i]}"
done

curl -fsS --max-time 15 -D "$stage/id.headers" "https://${web##*/}/.well-known/openid-configuration" -o "$stage/discovery.json"
curl -fsS --max-time 15 -D "$stage/demo.headers" "https://${demo_web##*/}/" -o /dev/null
for headers in "$stage/id.headers" "$stage/demo.headers"; do
    grep -iq '^strict-transport-security: max-age=31536000' "$headers"
done
python3 - "$stage/discovery.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    data = json.load(source)
assert data['response_types_supported'] == ['code']
assert data['code_challenge_methods_supported'] == ['S256']
PY
printf 'DIEPTHAO_SECURITY_READY %s\n' "$backup"
