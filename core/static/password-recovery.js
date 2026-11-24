(() => {
  const language = document.documentElement.lang === 'en' ? 'en' : 'pt';
  const requestForm = document.getElementById('password-recovery-form');

  if (requestForm) {
    const button = document.getElementById('recovery-button');
    const busy = document.getElementById('recovery-busy');
    const success = document.getElementById('recovery-success');
    const error = document.getElementById('recovery-error');
    const submitLabel = button.querySelector('span');
    const originalLabel = submitLabel.textContent;

    requestForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      success.hidden = true;
      error.hidden = true;
      if (!requestForm.reportValidity()) return;
      button.disabled = true;
      submitLabel.textContent = language === 'en' ? 'Sending…' : 'A enviar…';
      busy.textContent = language === 'en' ? 'Submitting your request securely…' : 'A enviar o pedido em segurança…';
      try {
        const body = new URLSearchParams(new FormData(requestForm));
        const response = await fetch(requestForm.action, {
          method: 'POST',
          credentials: 'same-origin',
          headers: {'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'},
          body: body.toString(),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok || response.status !== 202) throw new Error('recovery_request_unavailable');
        success.textContent = payload.message || (language === 'en'
          ? 'If your account can recover a password, you will receive a link by email.'
          : 'Se a conta puder recuperar password, receberás uma ligação por email.');
        success.hidden = false;
        requestForm.reset();
      } catch (_error) {
        error.hidden = false;
      } finally {
        button.disabled = false;
        submitLabel.textContent = originalLabel;
        busy.textContent = '';
      }
    });
  }

  const resetForm = document.getElementById('password-reset-form');
  if (!resetForm) return;

  const state = document.getElementById('reset-status');
  const submitButton = document.getElementById('reset-button');
  const busy = document.getElementById('reset-busy');
  const retry = document.getElementById('retry-csrf');
  const recoveryLink = document.getElementById('reset-recovery-link');
  const loginLink = document.getElementById('reset-login-link');
  const password = document.getElementById('new-password');
  const confirmation = document.getElementById('confirm-password');
  const submitLabel = submitButton.querySelector('span');
  const originalLabel = submitLabel.textContent;
  let token = new URLSearchParams(window.location.hash.slice(1)).get('token') || '';
  let csrfToken = '';

  // The token is a bearer secret. Keep it only in memory and remove the fragment
  // from the visible URL and current history entry before making any requests.
  if (window.location.hash) {
    window.history.replaceState(window.history.state, document.title,
      window.location.pathname + window.location.search);
  }

  function showState(kind, message) {
    state.className = 'notice ' + (kind === 'success' ? 'success' : (kind === 'error' ? 'error' : ''));
    state.textContent = message;
    state.hidden = false;
  }

  function invalidLink() {
    token = '';
    resetForm.hidden = true;
    retry.hidden = true;
    showState('error', language === 'en'
      ? 'This recovery link is invalid or has expired. Request a new link to continue.'
      : 'Esta ligação é inválida ou expirou. Pede uma nova ligação para continuar.');
    recoveryLink.hidden = false;
    loginLink.hidden = false;
  }

  async function obtainCsrf() {
    retry.hidden = true;
    showState('', language === 'en' ? 'Checking your reset link…' : 'A validar a ligação de recuperação…');
    try {
      const response = await fetch('/auth/password-reset/csrf', {
        method: 'GET', credentials: 'same-origin', cache: 'no-store',
        headers: {'Accept': 'application/json'},
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || typeof payload.csrf_token !== 'string' || payload.csrf_token.length < 32) {
        throw new Error('reset_csrf_unavailable');
      }
      csrfToken = payload.csrf_token;
      state.hidden = true;
      resetForm.hidden = false;
      recoveryLink.hidden = true;
      loginLink.hidden = true;
      return true;
    } catch (_error) {
      resetForm.hidden = true;
      showState('error', language === 'en'
        ? 'The secure reset service is temporarily unavailable. Try again shortly.'
        : 'O serviço seguro de redefinição está temporariamente indisponível. Tenta novamente dentro de momentos.');
      retry.hidden = false;
      return false;
    }
  }

  retry.addEventListener('click', () => { void obtainCsrf(); });
  confirmation.addEventListener('input', () => confirmation.setCustomValidity(''));
  password.addEventListener('input', () => confirmation.setCustomValidity(''));

  resetForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (password.value !== confirmation.value) {
      confirmation.setCustomValidity(language === 'en'
        ? 'The passwords do not match.' : 'As passwords não coincidem.');
      resetForm.reportValidity();
      return;
    }
    if (!resetForm.reportValidity()) return;
    submitButton.disabled = true;
    submitLabel.textContent = language === 'en' ? 'Updating…' : 'A alterar…';
    busy.textContent = language === 'en' ? 'Updating your password securely…' : 'A alterar a password em segurança…';
    try {
      const response = await fetch(resetForm.action, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: {'Accept': 'application/json', 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken},
        body: JSON.stringify({token, new_password: password.value}),
      });
      const payload = await response.json().catch(() => ({}));
      if (response.status === 200 && payload.status === 'password_updated') {
        token = '';
        resetForm.reset();
        resetForm.hidden = true;
        showState('success', language === 'en'
          ? 'Your password has been changed. Sign in with your new password.'
          : 'A password foi alterada. Inicia sessão com a nova password.');
        recoveryLink.hidden = true;
        loginLink.hidden = false;
        return;
      }
      if (response.status === 400 && payload.error === 'reset_link_invalid_or_expired') {
        invalidLink();
        return;
      }
      throw new Error('password_reset_unavailable');
    } catch (_error) {
      showState('error', language === 'en'
        ? 'We could not change the password right now. Your link may still be used; try again.'
        : 'Não foi possível alterar a password agora. A ligação poderá continuar válida; tenta novamente.');
    } finally {
      submitButton.disabled = false;
      submitLabel.textContent = originalLabel;
      busy.textContent = '';
    }
  });

  if (!token) invalidLink();
  else void obtainCsrf();
})();
