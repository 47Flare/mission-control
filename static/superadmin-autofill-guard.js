document.querySelectorAll('[data-autofill-guard]').forEach((field) => {
  field.addEventListener('focus', () => field.removeAttribute('readonly'), { once: true });
});
