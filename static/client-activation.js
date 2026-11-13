(() => {
  const field = document.getElementById("activation-token");
  if (field && !field.value && location.hash.length > 1) {
    field.value = location.hash.slice(1);
    history.replaceState(null, "", location.pathname);
  }
})();
