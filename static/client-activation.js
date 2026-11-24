(() => {
  const fields = document.querySelectorAll(".activation-token");
  if (fields.length && location.hash.length > 1) {
    fields.forEach((field) => { if (!field.value) field.value = location.hash.slice(1); });
    history.replaceState(null, "", location.pathname);
  }
})();
