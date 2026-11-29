(function () {
  const script = document.currentScript;
  const rendered = script && script.dataset.renderedLanguage === 'en' ? 'en' : 'pt';
  const valid = value => value === 'pt' || value === 'en';
  const preferred = () => {
    try {
      const saved = localStorage.getItem('47flare_lang');
      if (valid(saved)) return saved;
    } catch (_) {}
    return (navigator.language || '').toLowerCase().startsWith('en') ? 'en' : 'pt';
  };
  const persist = value => {
    try { localStorage.setItem('47flare_lang', value); } catch (_) {}
    document.cookie = 'servers_manager_lang=' + value + '; Path=/; Max-Age=31536000; SameSite=Lax' +
      (location.protocol === 'https:' ? '; Secure' : '');
  };
  const apply = value => {
    if (!valid(value)) return;
    persist(value);
    const url = new URL(location.href);
    if (rendered !== value) {
      url.searchParams.set('_sm_lang', value);
      location.replace(url.href);
      return;
    }
    if (url.searchParams.get('_sm_lang') === value) {
      url.searchParams.delete('_sm_lang');
      history.replaceState(null, '', url.href);
    }
  };

  const initialUrl = new URL(location.href);
  const requested = initialUrl.searchParams.get('_sm_lang');
  if (valid(requested) && requested === rendered) {
    initialUrl.searchParams.delete('_sm_lang');
    history.replaceState(null, '', initialUrl.href);
  }
  const currentPreference = preferred();
  if (currentPreference !== rendered) apply(currentPreference);

  document.addEventListener('click', function (event) {
    const choice = event.target instanceof Element ? event.target.closest('[data-lang-choice]') : null;
    if (choice && valid(choice.dataset.langChoice)) apply(choice.dataset.langChoice);
  }, true);
  window.addEventListener('storage', function (event) {
    if (event.key === '47flare_lang' && valid(event.newValue)) apply(event.newValue);
  });
})();
