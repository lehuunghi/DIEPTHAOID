<section class="panel" id="tich-hop">
    <h2>Tích hợp DIEPTHAO ID vào website hoặc dịch vụ khác</h2>
    <p>Với website tự phát triển, dùng thư viện OpenID Connect (OIDC). Với dịch vụ có sẵn, tìm mục <strong>SSO</strong>, <strong>OpenID Connect</strong> hoặc <strong>Custom OIDC</strong> trong phần cài đặt đăng nhập.</p>
    <ol class="steps">
        <li><strong>Lấy URL callback.</strong> Sao chép địa chỉ HTTPS mà sản phẩm hoặc thư viện cung cấp. Ví dụ <code>https://app.example.com/auth/callback</code>. Khi đăng ký, nhập đúng tên miền, đường dẫn và dấu gạch chéo cuối nếu có.</li>
        <li><strong>Đăng ký sản phẩm.</strong> <?php if ($admin): ?>Vào <a href="/admin/?view=clients#dang-ky-san-pham">Sản phẩm OIDC</a> và mở <strong>Đăng ký sản phẩm</strong>.<?php else: ?>Gửi tên sản phẩm và URL callback cho quản trị viên DIEPTHAO ID để đăng ký.<?php endif; ?> Chọn <strong>Có máy chủ backend</strong> nếu sản phẩm lưu được bí mật trên máy chủ. Với ứng dụng chạy hoàn toàn trong trình duyệt, chọn <strong>Ứng dụng công khai dùng PKCE</strong>.</li>
        <li><strong>Điền cấu hình SSO.</strong> Nhập Client ID đã cấp và các giá trị bên dưới. Với sản phẩm có backend, lưu Client secret trong cấu hình riêng trên máy chủ.</li>
        <li><strong>Liên kết tài khoản tại sản phẩm.</strong> Dùng cặp <code>iss</code> và <code>sub</code> từ ID token đã xác thực làm định danh ổn định. Sản phẩm tự quyết định quyền truy cập của tài khoản đó.</li>
        <li><strong>Kiểm tra.</strong> Thử đăng nhập, quay về callback và đăng xuất. Sau đó mở sản phẩm thứ hai trong cùng trình duyệt để kiểm tra SSO. Bạn có thể dùng <a href="https://login-demo.diepthao.net/">website demo</a> để xem luồng mẫu.</li>
    </ol>
</section>
<section class="panel" aria-labelledby="oidc-settings">
    <h2 id="oidc-settings">Thông số OpenID Connect</h2>
    <dl>
        <dt>Issuer</dt><dd><code>https://id.diepthao.net</code></dd>
        <dt>Discovery URL</dt><dd><a href="/.well-known/openid-configuration">https://id.diepthao.net/.well-known/openid-configuration</a></dd>
        <dt>Luồng đăng nhập</dt><dd><code>Authorization Code</code> với <code>PKCE S256</code></dd>
        <dt>Scopes</dt><dd><code>openid profile</code></dd>
    </dl>
    <details>
        <summary>Địa chỉ endpoint khi dịch vụ yêu cầu nhập thủ công</summary>
        <dl>
            <dt>Authorization</dt><dd><code>https://id.diepthao.net/module.php/oidc/authorization</code></dd>
            <dt>Token</dt><dd><code>https://id.diepthao.net/module.php/oidc/token</code></dd>
            <dt>UserInfo</dt><dd><code>https://id.diepthao.net/module.php/oidc/userinfo</code></dd>
            <dt>JWKS</dt><dd><code>https://id.diepthao.net/module.php/oidc/jwks</code></dd>
            <dt>End session</dt><dd><code>https://id.diepthao.net/module.php/oidc/end-session</code></dd>
        </dl>
    </details>
</section>
