(() => {
  const stockPath = '/module.php/core/loginuserpass';
  const validState = /^_[a-f0-9]{32,128}$/i;
  const parseChallenge = (value) => {
    if (typeof value !== 'string') return null;
    try {
      const url = new URL(value, location.origin);
      if (url.origin === location.origin && url.pathname === stockPath
          && validState.test(url.searchParams.get('AuthState') || '')) return url;
    } catch {
      return null;
    }
    return null;
  };

  const form = document.querySelector('body[id="core:loginuserpass"] form#f');
  if (form) {
    const help = document.querySelector('#portalcontent > .pure-form-message');
    if (help) {
      while (help.previousElementSibling?.matches('br')) help.previousElementSibling.remove();
      help.remove();
    }
    const challenge = parseChallenge(form.getAttribute('action'));
    if (!challenge) return;
    const vietnamese = document.documentElement.lang.toLowerCase().startsWith('vi');
    document.title = vietnamese ? 'Đăng nhập · DIEPTHAO' : 'Sign in · DIEPTHAO';
    const heading = document.querySelector('#portalcontent h1');
    if (heading) {
      heading.textContent = vietnamese ? 'Đăng nhập' : 'Sign in';
      const intro = heading.nextElementSibling;
      if (intro?.matches('p')) {
        intro.textContent = vietnamese ? 'Dùng tài khoản DIEPTHAO để tiếp tục.' : 'Continue with your DIEPTHAO account.';
      }
    }
    // The form keeps the original OIDC challenge. History is scoped to this tab.
    history.replaceState({ diepthaoLogin: challenge.pathname + challenge.search, at: Date.now() }, '', '/login');
    return;
  }

  if (document.body.id !== 'diepthao-login') return;
  const saved = history.state;
  const challenge = saved && Date.now() - saved.at < 10 * 60 * 1000
    ? parseChallenge(saved.diepthaoLogin)
    : null;
  location.replace(challenge ? challenge.pathname + challenge.search : '/manager.php');
})();
