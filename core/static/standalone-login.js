(() => {
  const form = document.getElementById('login-form');
  const button = document.getElementById('submit-button');
  const status = document.getElementById('submit-status');
  if (!form || !button || !status) return;

  const label = button.querySelector('span');
  const original = label.textContent;
  const busy = document.documentElement.lang === 'en' ? 'Signing in…' : 'A iniciar sessão…';
  form.addEventListener('submit', (event) => {
    if (!form.reportValidity()) {
      event.preventDefault();
      status.textContent = document.documentElement.lang === 'en'
        ? 'Complete the required fields to continue.'
        : 'Preenche os campos obrigatórios para continuar.';
      return;
    }
    if (button.disabled) {
      event.preventDefault();
      return;
    }
    button.disabled = true;
    label.textContent = busy;
    status.textContent = busy;
  });

  window.addEventListener('pageshow', () => {
    button.disabled = false;
    label.textContent = original;
    status.textContent = '';
  });
})();
