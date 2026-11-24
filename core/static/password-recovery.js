(() => {
  const isEnglish = document.documentElement.lang.toLowerCase().startsWith('en');
  const copy = isEnglish ? {
    sending: 'Sending…', sent: 'If the account can recover its password, a link will be sent by email.',
    requestError: 'We could not process the request. Try again later.',
    invalidLink: 'This link is invalid or has expired. Request a new one.',
    mismatch: 'The passwords do not match.', short: 'Use at least 14 characters.',
    saving: 'Updating…', updated: 'Password updated. You can now sign in with the new password.',
    resetError: 'We could not update the password. Request a new link and try again.'
  } : {
    sending: 'A enviar…', sent: 'Se a conta puder recuperar password, receberá uma ligação por email.',
    requestError: 'Não foi possível processar o pedido. Tenta novamente mais tarde.',
    invalidLink: 'Esta ligação é inválida ou expirou. Pede uma nova ligação.',
    mismatch: 'As passwords não coincidem.', short: 'Utiliza pelo menos 14 caracteres.',
    saving: 'A atualizar…', updated: 'Password atualizada. Já podes iniciar sessão com a nova password.',
    resetError: 'Não foi possível atualizar a password. Pede uma nova ligação e tenta novamente.'
  };

  const requestForm = document.getElementById('password-recovery-form');
  if (requestForm) {
    const button = document.getElementById('recovery-submit');
    const status = document.getElementById('recovery-status');
    const label = button.querySelector('span');
    const initial = label.textContent;
    requestForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!requestForm.reportValidity() || button.disabled) return;
      button.disabled = true;
      label.textContent = copy.sending;
      status.textContent = copy.sending;
      try {
        const response = await fetch(requestForm.action, {
          method: 'POST', credentials: 'same-origin', cache: 'no-store',
          headers: {'Content-Type': 'application/json', 'Accept': 'application/json',
            'X-CSRF-Token': requestForm.elements.csrf_token.value},
          body: JSON.stringify({email: requestForm.elements.email.value})
        });
        status.textContent = response.status === 202 ? copy.sent : copy.requestError;
        status.className = `submit-status recovery-status notice ${response.status === 202 ? 'success' : 'error'}`;
        if (response.status === 202) requestForm.reset();
      } catch (_) {
        status.textContent = copy.requestError;
        status.className = 'submit-status recovery-status notice error';
      } finally {
        button.disabled = false;
        label.textContent = initial;
      }
    });
  }

  const resetForm = document.getElementById('password-reset-form');
  if (!resetForm) return;
  let token = '';
  try {
    token = new URLSearchParams(window.location.hash.slice(1)).get('token') || '';
  } catch (_) { token = ''; }
  // The bearer token lives only in the fragment and short-lived JS memory.
  window.history.replaceState(null, document.title, window.location.pathname);

  const button = document.getElementById('reset-submit');
  const status = document.getElementById('reset-status');
  const label = button.querySelector('span');
  const initial = label.textContent;
  const loginLink = document.getElementById('reset-login-link');
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(token)) {
    token = '';
    button.disabled = true;
    status.textContent = copy.invalidLink;
    status.className = 'submit-status recovery-status notice error';
  }

  resetForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!token || !resetForm.reportValidity() || button.disabled) return;
    const password = resetForm.elements.new_password.value;
    if (password.length < 14) {
      status.textContent = copy.short;
      status.className = 'submit-status recovery-status notice error';
      return;
    }
    if (password !== resetForm.elements.confirm_password.value) {
      status.textContent = copy.mismatch;
      status.className = 'submit-status recovery-status notice error';
      return;
    }
    button.disabled = true;
    label.textContent = copy.saving;
    status.textContent = copy.saving;
    try {
      const response = await fetch(resetForm.action, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: {'Content-Type': 'application/json', 'Accept': 'application/json',
          'X-CSRF-Token': resetForm.elements.csrf_token.value},
        body: JSON.stringify({token, new_password: password})
      });
      token = '';
      if (response.status === 200) {
        status.textContent = copy.updated;
        status.className = 'submit-status recovery-status notice success';
        resetForm.reset();
        loginLink.hidden = false;
      } else if (response.status === 400) {
        status.textContent = copy.invalidLink;
        status.className = 'submit-status recovery-status notice error';
        button.disabled = true;
      } else {
        status.textContent = copy.resetError;
        status.className = 'submit-status recovery-status notice error';
        button.disabled = true;
      }
    } catch (_) {
      token = '';
      status.textContent = copy.resetError;
      status.className = 'submit-status recovery-status notice error';
      button.disabled = true;
    } finally {
      label.textContent = initial;
      if (token) button.disabled = false;
    }
  });
})();
