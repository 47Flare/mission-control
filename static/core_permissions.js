(function () {
  "use strict";
  const root = document.querySelector("[data-core-permissions]");
  if (!root) return;
  const search = root.querySelector("[data-permission-search]");
  const classification = root.querySelector("[data-classification-filter]");
  const status = root.querySelector("[data-status-filter]");
  const cards = Array.from(root.querySelectorAll("[data-account-card]"));
  const empty = root.querySelector("[data-filter-empty]");
  const normalize = (value) => (value || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLocaleLowerCase();
  function applyFilters() {
    let visible = 0;
    const term = normalize(search && search.value);
    cards.forEach((card) => {
      const matches = normalize(card.dataset.search).includes(term)
        && (!classification || classification.value === "all" || card.dataset.classification === classification.value)
        && (!status || status.value === "all" || card.dataset.status === status.value);
      card.hidden = !matches;
      if (matches) visible += 1;
    });
    if (empty) empty.hidden = visible > 0;
  }
  [search, classification, status].filter(Boolean).forEach((field) => {
    field.addEventListener(field === search ? "input" : "change", applyFilters);
  });
  applyFilters();
})();
