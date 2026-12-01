# DIEPTHAO ID

Dịch vụ đăng nhập một lần (SSO) cho nhiều website, sử dụng PHP, SQLite, SimpleSAMLphp và OpenID Connect (OIDC). Mỗi website đăng ký một client riêng. Người dùng xác thực tại máy chủ DIEPTHAO ID và có thể dùng lại phiên SSO khi sang sản phẩm khác.

| Thành phần | Địa chỉ triển khai |
| --- | --- |
| Đăng nhập | [id.diepthao.net/login](https://id.diepthao.net/login) |
| Hồ sơ và bảo mật | [id.diepthao.net/manager.php](https://id.diepthao.net/manager.php) |
| Quản trị | [id.diepthao.net/admin/](https://id.diepthao.net/admin/) |
| Website thử đăng nhập | [login-demo.diepthao.net](https://login-demo.diepthao.net/) |

## Chức năng

- Đăng nhập bằng tên người dùng và mật khẩu. Tài khoản có thể bật xác thực hai lớp (TOTP) bằng khóa thiết lập và dùng mã dự phòng một lần.
- Tự cập nhật tên đăng nhập, email hồ sơ và mật khẩu. Trang tài khoản hiển thị 50 lượt xác thực OIDC gần nhất của chính người dùng, theo giờ Việt Nam.
- Quản trị tài khoản, đăng ký client OIDC, quản lý URL callback, xoay vòng Client secret và xem nhật ký thao tác.
- Tích hợp sản phẩm bằng Authorization Code và PKCE S256. Website mẫu minh họa luồng chuyển hướng toàn trang.
- Trang quản trị yêu cầu 2FA. Mật khẩu mới có ít nhất 15 ký tự. Người dùng có thể thu hồi toàn bộ phiên tại **Tài khoản DIEPTHAO → Bảo mật**.
- Xác minh email và đặt lại mật khẩu bằng liên kết dùng một lần. Người dùng xem và thu hồi từng phiên đăng nhập, xem nhật ký bảo mật và nhận email khi có thay đổi quan trọng.

## Bố cục mã nguồn

| Đường dẫn | Nội dung |
| --- | --- |
| [`nghi-id-admin/`](nghi-id-admin/) | Trang quản trị, cổng tài khoản, đổi mật khẩu, dữ liệu SQLite, xác thực TOTP và lịch sử OIDC |
| [`diepthao-login-theme/`](diepthao-login-theme/) | Trang `/login`, giao diện SimpleSAMLphp và font Be Vietnam Pro |
| [`nghi-id-demo/`](nghi-id-demo/) | Ứng dụng PHP mẫu đóng vai trò OIDC client |
| [`deploy-account.sh`](deploy-account.sh) | Triển khai lớp tài khoản trên bản cài SimpleSAMLphp đã chuẩn bị và kiểm tra trang đăng nhập |
| [`deploy-security.sh`](deploy-security.sh) | Áp dụng và xác minh chính sách PKCE S256, HSTS và thu hồi phiên trên bản triển khai cPanel có website mẫu |
| [`deploy-workflows.sh`](deploy-workflows.sh) | Triển khai xác minh email, khôi phục mật khẩu, theo dõi từng phiên và nhật ký bảo mật |

## Cài đặt trên cPanel

### 1. Chuẩn bị hosting

- cPanel có Terminal hoặc SSH, PHP 8.3 trở lên với `pdo_sqlite`, `sodium`, `openssl` và `curl`, cùng các phần mở rộng theo yêu cầu của SimpleSAMLphp.
- Có Composer, Bash, Python 3 và `curl` dòng lệnh. PHP dòng lệnh và PHP dùng cho website cần cùng hỗ trợ các phần mở rộng cần thiết.
- Tạo tên miền ID trong **Domains**, trỏ DNS về hosting và cấp chứng chỉ HTTPS. Dùng thư mục riêng cho bản cài PHP, cơ sở dữ liệu và khóa.

Ví dụ bố cục. Thay `id.diepthao.net` bằng tên miền của bản cài nếu dùng máy chủ khác.

```text
$HOME/
├── DIEPTHAOID/            # Mã nguồn kho này
├── nghi-id-ssp/           # SimpleSAMLphp, cấu hình, khóa, dữ liệu
│   ├── admin-panel/
│   ├── config/
│   ├── private-data/
│   └── public/
└── id.diepthao.net/       # Document root mà cPanel phục vụ
```

```bash
git clone https://github.com/lehuunghi/DIEPTHAOID.git "$HOME/DIEPTHAOID"
php -v
php -m
```

Với tên miền khác, rà soát các giá trị `id.diepthao.net`, `login-demo.diepthao.net` và đường dẫn document root trong PHP, script triển khai và hướng dẫn hiển thị. `deploy-account.sh` kiểm tra HTTP trên tên miền ghi trong script. `nghi-id-demo/app.php` cũng có tên miền ID trong Content Security Policy cho biểu mẫu. Có thể tìm các vị trí bằng `git grep -n -E 'id\.diepthao\.net|login-demo\.diepthao\.net'`.

### 2. Cài SimpleSAMLphp và module OIDC

1. Cài bản phát hành SimpleSAMLphp trong `$HOME/nghi-id-ssp` theo [hướng dẫn chính thức](https://simplesamlphp.org/docs/stable/simplesamlphp-install.html). Chọn cặp phiên bản theo [bảng tương thích OIDC](https://simplesamlphp.org/docs/contrib_modules/oidc/1-oidc.html). Tài liệu upstream liệt kê SimpleSAMLphp 2.5 và module OIDC 6.4 cho PHP 8.3 trở lên.
2. Trong thư mục đó, dùng Composer để cài `simplesamlphp/simplesamlphp-module-oidc` và `simplesamlphp/simplesamlphp-module-sqlauth`. Kiểm tra `modules/oidc` và `modules/sqlauth` sau khi cài.
3. Trỏ web server chỉ vào nội dung công khai trong `public/`. Với document root riêng như sơ đồ trên, dùng cơ chế alias hoặc liên kết cùng chủ sở hữu mà hosting hỗ trợ để xuất các entry point công khai của SimpleSAMLphp như `index.php`, `module.php` và `assets`. Xác minh `module.php` chạy được trước khi triển khai. Các file PHP và tài nguyên DIEPTHAO được đặt trong document root của tên miền ID.
4. Đặt `baseurlpath` tại gốc HTTPS của tên miền ID. Tạo `secretsalt` riêng, cấu hình `technicalcontact_email`, bảo vệ giao diện upstream và bật các module cần thiết theo tài liệu cài đặt.
5. Sao chép mẫu `modules/oidc/config/module_oidc.php.dist` sang `config/module_oidc.php`. Tạo cặp khóa ký riêng và chạy migration trong [hướng dẫn cài module OIDC](https://simplesamlphp.org/docs/contrib_modules/oidc/2-oidc-installation.html). Đặt issuer thành URL HTTPS của tên miền ID. Giữ `authproc.oidc` với dòng `// Add authproc filters here` để script gắn bộ lọc lịch sử. Đặt `ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE` thành `uid`.

Ứng dụng quản trị đọc cả `nghi_users` và `oidc_client` từ cùng cơ sở dữ liệu. Trong `config/config.php`, cấu hình kết nối OIDC trước khi chạy migration.

```php
'database.dsn' => 'sqlite:' . __DIR__ . '/../private-data/nghi.sqlite',
'database.username' => '',
'database.password' => '',
```

Tạo thư mục `private-data` với quyền `700`. Sau khi migration OIDC chạy xong, dùng SQLite CLI hoặc PDO để tạo bảng tài khoản với lược đồ bên dưới. Giữ file cơ sở dữ liệu ở quyền `600` nếu PHP web và CLI chạy cùng người dùng.

```sql
CREATE TABLE IF NOT EXISTS nghi_users (
    uid TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);
```

### 3. Cấu hình nguồn xác thực và đường dẫn

Thêm nguồn sau vào `$config` trong `config/authsources.php`. Giữ các nguồn khác đang sử dụng. `deploy-account.sh` chuyển `sqlauth:SQL2` của cấu hình này sang lớp xác thực DIEPTHAO.

```php
'nghi-users' => [
    'sqlauth:SQL2',
    'databases' => ['users' => [
        'dsn' => 'sqlite:' . __DIR__ . '/../private-data/nghi.sqlite',
        'username' => '',
        'password' => '',
    ]],
    'auth_queries' => ['local' => [
        'database' => 'users',
        'query' => 'SELECT uid, username, display_name AS displayName, password_hash FROM nghi_users WHERE username = :username AND enabled = 1',
        'password_verify_hash_column' => 'password_hash',
    ]],
],
```

Trong `config/config.php`, bật `sqlauth`, `oidc` và `diepthao` trong mảng `module.enable`. Đặt `theme.use` thành `diepthao:brand`, `theme.header` thành `DIEPTHAO`, `language.default` thành `vi`, `language.available` thành `['vi']` và `frontpage.redirect` thành URL `/login` của tên miền ID. Trên cPanel dùng Apache, thêm các quy tắc dưới đây vào `.htaccess` của tên miền ID theo thứ tự, trước quy tắc bắt tất cả đường dẫn nếu có.

```apache
RewriteEngine On
RewriteRule ^login/?$ diepthao-login.php [L]
RewriteRule ^module\.php/(?:admin|oidc/admin)(?:/|$) - [F,L]
RewriteRule ^ - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteRule ^\.well-known/openid-configuration$ module.php/oidc/.well-known/openid-configuration [L]
```

### 4. Chép tài nguyên và triển khai

```bash
cd "$HOME/DIEPTHAOID"
app="$HOME/nghi-id-ssp"
web="$HOME/id.diepthao.net"

install -d -m 700 "$app/admin-panel" "$app/modules/diepthao/themes/brand/default"
install -d -m 755 "$web/admin" "$web/diepthao-assets"
install -m 644 diepthao-login-theme/assets/* "$web/diepthao-assets/"
install -m 600 diepthao-login-theme/theme/_footer.twig "$app/modules/diepthao/themes/brand/default/"
install -m 600 nghi-id-admin/Store.php nghi-id-admin/install.php "$app/admin-panel/"
php "$app/admin-panel/install.php"
bash deploy-account.sh
```

Script yêu cầu cấu hình SQL/OIDC và mẫu Twig có cấu trúc mà nó nhận diện. Chạy trên môi trường thử trước nếu nâng phiên bản upstream. Nếu báo `Unexpected source structure` hoặc `Unexpected login help markup`, đối chiếu với file đang cài trước khi tiếp tục. Khi có lỗi sau lúc chép tệp, script khôi phục tệp từ bản sao lưu trong `private-data/account-backup.*`. Sao lưu SQLite và khóa riêng trước khi cập nhật vì việc khôi phục tệp triển khai không hoàn tác migration đã chạy.

### 5. Tạo quản trị viên đầu tiên

Đặt wrapper sau trong `$HOME/id.diepthao.net/admin/index.php`. Wrapper chỉ mở trang khi đã có cờ kích hoạt, sau đó lớp quản trị tiếp tục kiểm tra tài khoản và quyền trong SQLite.

```php
<?php
declare(strict_types=1);

$app = dirname(__DIR__, 2) . '/nghi-id-ssp';
if (!is_file($app . '/private-data/admin-enabled')) {
    http_response_code(404);
    exit;
}
require $app . '/admin-panel/index.php';
```

Nếu đã có tài khoản, chạy `install.php --grant-admin TÊN_ĐĂNG_NHẬP` rồi tạo cờ kích hoạt. Với cơ sở dữ liệu mới, ví dụ dưới đây tạo tài khoản `admin` với mật khẩu nhập ẩn và khóa định danh ngẫu nhiên. Chạy một lần ở Terminal riêng của hosting.

```bash
app="$HOME/nghi-id-ssp"
read -r -s -p 'Mật khẩu mới của admin (ít nhất 15 ký tự ASCII): ' dt_admin_password
printf '\n'
printf '%s' "$dt_admin_password" | php -r '
    $password = stream_get_contents(STDIN);
    if (strlen($password) < 15 || strlen($password) > 72) {
        fwrite(STDERR, "Mat khau phai dai 15-72 byte.\n");
        exit(1);
    }
    require $argv[1] . "/admin-panel/Store.php";
    $store = new NghiAdminStore($argv[1] . "/private-data/nghi.sqlite");
    $store->query("INSERT INTO nghi_users (uid, username, display_name, password_hash) VALUES (?, ?, ?, ?)",
        [bin2hex(random_bytes(16)), "admin", "Quản trị viên", password_hash($password, PASSWORD_DEFAULT)]);
' "$app" && php "$app/admin-panel/install.php" --grant-admin admin && touch "$app/private-data/admin-enabled"
unset dt_admin_password
```

Mở `/manager.php`, đăng nhập và bật TOTP tại **Tài khoản DIEPTHAO → Bảo mật**. Lưu mã dự phòng vào nơi an toàn, đăng nhập lại với TOTP rồi vào `/admin/` để quản lý người dùng.

## Thêm một website hoặc dịch vụ mới

1. Bên website cần tích hợp, bật **OpenID Connect** hoặc chọn thư viện OIDC phù hợp. Sao chép URL callback HTTPS chính xác do dịch vụ cung cấp. Ví dụ `https://app.example.com/auth/callback`.
2. Vào **Quản trị → Sản phẩm OIDC → Đăng ký sản phẩm**. Chọn **Có máy chủ backend** nếu website giữ được bí mật phía máy chủ. Chọn **Ứng dụng công khai dùng PKCE** cho ứng dụng chạy trong trình duyệt có hỗ trợ OIDC public client. Nhập từng URL callback đã biết và URL quay lại sau đăng xuất nếu dùng.
3. Lưu Client ID và bí mật được cấp vào cấu hình môi trường của website. Client secret của loại backend hiển thị khi tạo hoặc xoay vòng. Giữ bí mật phía máy chủ, ngoài Git và ngoài mã gửi tới trình duyệt.
4. Điền các trường OIDC. Với dịch vụ có sẵn, mục SSO có thể gọi Issuer là **Authority** hoặc **Provider URL**.

   | Trường | Giá trị cho máy chủ DIEPTHAO ID |
   | --- | --- |
   | Issuer | `https://id.diepthao.net` |
   | Discovery URL | `https://id.diepthao.net/.well-known/openid-configuration` |
   | Grant / response | `authorization_code` / `code` |
   | PKCE | `S256` |
   | Scopes | `openid profile` |
   | Client ID | Giá trị do quản trị cấp cho sản phẩm |
   | Client secret | Giá trị dành cho ứng dụng có backend |

5. Dùng thư viện để kiểm tra callback, `state`, chữ ký, `iss`, `aud`, thời hạn của ID token và `nonce` nếu luồng dùng nonce. Gắn tài khoản nội bộ với cặp `iss` + `sub`. Tên đăng nhập và email hồ sơ có thể thay đổi. Email hồ sơ hiện chưa qua xác minh và không dùng để cấp quyền tự động.
6. Tạo phiên riêng của website từ kết quả đã xác thực. Để áp dụng thu hồi tập trung, lưu access token phía máy chủ và kiểm tra tại UserInfo khi truy cập nội dung được bảo vệ. Kiểm tra `sub` trong phản hồi, kết thúc phiên ứng dụng khi token bị từ chối và từ chối phục vụ nội dung bảo vệ khi không thể xác minh phiên. Thử đăng nhập qua hai sản phẩm trong cùng trình duyệt để xác minh SSO, rồi kiểm tra đăng xuất của từng sản phẩm. Nếu dịch vụ chỉ hỗ trợ SAML, cần xây dựng cấu hình tích hợp SAML riêng.

Khi dịch vụ yêu cầu endpoint riêng lẻ, dùng các giá trị `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri` và `end_session_endpoint` trong Discovery JSON của máy chủ đang dùng.

## Chạy website mẫu PHP

1. Đăng ký một client backend với callback `https://login-demo.diepthao.net/callback.php`, hoặc URL tương ứng cho website mẫu của bạn.
2. Chép `nghi-id-demo/` vào một thư mục ứng dụng riêng ngoài web root của demo. Chạy `composer install --no-dev` ở thư mục đó.
3. Tạo `config.php` trong thư mục ứng dụng riêng từ mẫu sau. Chỉ dùng giá trị bí mật do máy chủ OIDC cấp.

```php
<?php
return [
    'issuer' => 'https://id.diepthao.net',
    'site' => 'https://login-demo.diepthao.net',
    'client_id' => 'THAY_BANG_CLIENT_ID',
    'client_secret' => 'THAY_BANG_CLIENT_SECRET',
];
```

4. Trong document root của demo, tạo các wrapper tương ứng. Mỗi wrapper gán `$route`, sau đó `require` đường dẫn tuyệt đối đến `app.php` trong thư mục ứng dụng riêng. Chép `demo.css` vào document root.

   | File công khai | `$route` |
   | --- | --- |
   | `index.php` | `home` |
   | `callback.php` | `callback` |
   | `san-pham.php` | `product` |

```php
<?php
$route = 'home';
require dirname(__DIR__) . '/nghi-id-demo/app.php';
```

5. Mở website mẫu, bấm đăng nhập rồi kiểm tra trang sản phẩm và lịch sử trong `/manager.php`. Nút đăng xuất của mẫu kết thúc phiên của website mẫu. Nếu phiên DIEPTHAO ID còn hiệu lực, bấm đăng nhập lại để thử SSO.

## Kiểm tra và vận hành

### Áp dụng chính sách bảo mật trên cPanel

Sau khi đã triển khai ID và website mẫu, chạy `bash deploy-security.sh` từ thư mục kho mã. Script dành cho bố cục cPanel ở trên, với demo riêng trong `$HOME/nghi-id-demo`, document root `$HOME/login-demo.diepthao.net` và module OIDC `v6.4.6`. Script kiểm tra đúng phiên bản trước khi chỉnh mã upstream. Hãy rà soát lại bản chỉnh và chạy kiểm thử trên môi trường thử khi nâng cấp module. Với bản cài dùng riêng máy chủ ID, áp dụng các phần tương ứng cho máy chủ đó.

Cấu hình sau triển khai chỉ nhận Authorization Code và PKCE S256 trên luồng cấp quyền. HSTS có hiệu lực trên từng tên miền đã cấu hình HTTPS. Khi đổi mật khẩu, khóa tài khoản, thay đổi 2FA hoặc chọn **Đăng xuất khỏi mọi phiên**, DIEPTHAO ID vô hiệu hóa phiên SSO cũ và đánh dấu các mã, access token và refresh token của tài khoản là đã thu hồi. Website mẫu kiểm tra UserInfo ở mỗi lần truy cập trang được bảo vệ. Các sản phẩm muốn kết thúc phiên riêng theo chính sách tập trung cần triển khai bước kiểm tra này.

### Email, phiên đăng nhập và nhật ký bảo mật

Sau khi triển khai lớp tài khoản và áp dụng chính sách OIDC, chạy `bash deploy-workflows.sh`. Script này chỉ cần tên miền ID, không cần website demo. Bản chỉnh tích hợp với module OIDC `v6.4.6`. Khi nâng module, kiểm tra lại điểm gắn mã cấp quyền với phiên trước khi đưa vào sử dụng.

1. **Gửi thư.** Đặt địa chỉ gửi hợp lệ trong `$HOME/nghi-id-ssp/private-data/security-mail.php`. File trả về mảng PHP, ví dụ `<?php return ['from' => 'no-reply@diepthao.net'];`. Hosting cần hỗ trợ PHP `mail()` và dịch vụ gửi thư cho tên miền đã cấu hình. Kiểm tra SPF, DKIM và thư rác khi thử với hộp thư bạn quản lý.
2. **Cron.** Trong cPanel, tạo tác vụ mỗi phút và thay `/usr/local/bin/php` nếu máy chủ dùng PHP CLI ở đường dẫn khác. Chỉ đăng ký một Cron cho bộ gửi thư.

   ```bash
   /usr/local/bin/php "$HOME/nghi-id-ssp/admin-panel/deliver-security-mail.php" >> "$HOME/nghi-id-ssp/private-data/mail-worker.log" 2>&1
   ```

3. **Xác minh.** Trong **Tài khoản → Hồ sơ**, lưu email và xác nhận qua liên kết trong thư. Có thể yêu cầu gửi lại nếu ở trạng thái chờ xác minh. Địa chỉ đã xác minh trước đó vẫn là địa chỉ khôi phục cho đến khi xác minh địa chỉ mới. Xóa email khỏi hồ sơ sẽ tắt địa chỉ khôi phục. Liên kết xác minh hết hạn sau 60 phút.
4. **Đặt lại mật khẩu.** Mở `/khoi-phuc.php`, nhập tên đăng nhập và email đã xác minh. Liên kết có hiệu lực 20 phút và dùng một lần. Tài khoản bật 2FA cần thêm mã xác thực hoặc mã dự phòng. Sau khi đổi mật khẩu, đăng nhập lại bằng mật khẩu mới. Các phiên đã cấp bị thu hồi.
5. **Phiên.** Trong **Tài khoản → Phiên đăng nhập**, xem trình duyệt, thời gian bắt đầu và hoạt động gần nhất tại máy chủ ID. Chọn phiên cần thu hồi và xác nhận bằng mật khẩu hiện tại. Phiên có trước lần cập nhật xuất hiện sau khi người dùng đăng nhập lại. Token OIDC gắn với phiên bị thu hồi không còn hợp lệ tại UserInfo. Website tích hợp cần xác minh trạng thái token để kết thúc phiên riêng của mình.
6. **Nhật ký.** Người dùng xem sự kiện của mình trong **Tài khoản → Nhật ký bảo mật**. Quản trị viên xem đăng nhập thất bại, xác minh email, thay đổi mật khẩu, thay đổi 2FA và thu hồi phiên trong **Quản trị → Nhật ký bảo mật**. Các cảnh báo quan trọng được đưa vào hàng đợi gửi tới email đã xác minh. Cron xóa nhật ký bảo mật cũ hơn 90 ngày.

| Kiểm tra | Kết quả mong đợi |
| --- | --- |
| `curl -fsS https://id.diepthao.net/.well-known/openid-configuration` | JSON có issuer đúng và các endpoint HTTPS |
| Mở `/manager.php` trong phiên chưa đăng nhập | Chuyển sang biểu mẫu đăng nhập |
| Mở `/admin/` bằng tài khoản thường | Từ chối với HTTP 403 |
| Đăng nhập website mẫu rồi mở lịch sử | Có mục xác thực của website mẫu, theo giờ Việt Nam |
| Bật 2FA trên tài khoản thử rồi đăng nhập lại | Cần mật khẩu và mã TOTP hoặc mã dự phòng chưa dùng |

- **Callback sai.** Đối chiếu URL trên client và URL đã đăng ký, kể cả đường dẫn và dấu gạch chéo cuối. Đồng bộ issuer giữa client và Discovery.
- **HTTP 500.** Kiểm tra log PHP, phiên bản và phần mở rộng PHP đang phục vụ website, quyền SQLite và chế độ cho phép symlink. Kiểm tra `application/vendor/` của demo sau khi cài Composer.
- **Lịch sử trống.** Chỉ các lần xác thực OIDC đã đi qua bộ lọc lịch sử sau khi cài mới xuất hiện. Một lần mở lại website bằng phiên sẵn có của chính website không tạo yêu cầu OIDC mới.
- **Sao lưu.** Sao lưu SQLite bằng cơ chế sao lưu nhất quán của SQLite. Lưu cùng bộ cấu hình SimpleSAMLphp, khóa ký OIDC và `private-data/mfa.key` trong nơi sao lưu riêng được bảo vệ. Khóa MFA cần thiết để mở lại khóa TOTP đã lưu. Thử phục hồi trên môi trường thử.
- **Dữ liệu riêng.** Kho Git chỉ chứa mã và hướng dẫn. Giữ tệp cấu hình thật, khóa ký, bí mật client, bản sao SQLite và bản sao lưu ngoài document root và ngoài kho mã.
