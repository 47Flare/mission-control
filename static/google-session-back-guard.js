(() => {
  "use strict";

  const logoutForm = document.querySelector(
    'form[action="/dashboard/logout"][method="post"]'
  );
  if (!logoutForm || !logoutForm.querySelector('input[name="csrf"]')
      || typeof window.history?.pushState !== "function") {
    return;
  }

  const message = document.documentElement.lang === "en"
    ? "End the current session to choose another Google account? Cancel keeps this session active."
    : "Queres terminar a sessão atual para escolher outra conta Google? Cancelar mantém esta sessão ativa.";
  const guardState = { missionControlGoogleLoginBackGuard: true };
  let submitting = false;

  window.history.pushState(guardState, "", window.location.href);
  window.addEventListener("popstate", () => {
    if (submitting) return;
    if (window.confirm(message)) {
      submitting = true;
      logoutForm.requestSubmit();
      return;
    }
    window.history.pushState(guardState, "", window.location.href);
  });
})();
