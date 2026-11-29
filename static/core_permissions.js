(function () {
  "use strict";
  const root = document.querySelector("[data-core-permissions]");
  if (!root) return;
  const normalize = value => (value || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLocaleLowerCase();
  const search = root.querySelector("[data-permission-search]");
  const classification = root.querySelector("[data-classification-filter]");
  const status = root.querySelector("[data-status-filter]");
  const rows = Array.from(root.querySelectorAll("[data-account-row]"));
  const empty = root.querySelector("[data-filter-empty]");
  const pagination = root.querySelector("[data-pagination]");
  let page = 0;
  const pageSize = 20;
  function applyFilters() {
    const term = normalize(search && search.value);
    const filtered = rows.filter(row => normalize(row.dataset.search).includes(term)
      && (!classification || classification.value === "all" || row.dataset.classification === classification.value)
      && (!status || status.value === "all" || row.dataset.status === status.value));
    const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    page = Math.min(page, pages - 1);
    const visibleSet = new Set(filtered.slice(page * pageSize, (page + 1) * pageSize));
    rows.forEach(row => { row.hidden = !visibleSet.has(row); });
    if (empty) empty.hidden = filtered.length > 0;
    if (pagination) {
      pagination.hidden = filtered.length <= pageSize;
      const label = pagination.querySelector("[data-page-label]");
      if (label) label.textContent = (root.lang === "en" ? "Page " : "Página ") + (page + 1) + " / " + pages;
      const previous = pagination.querySelector("[data-page-prev]");
      const next = pagination.querySelector("[data-page-next]");
      if (previous) previous.disabled = page === 0;
      if (next) next.disabled = page >= pages - 1;
    }
    const count = root.querySelector("[data-account-count]");
    if (count) count.textContent = String(filtered.length);
  }
  [search, classification, status].filter(Boolean).forEach(field => {
    field.addEventListener(field === search ? "input" : "change", () => { page = 0; applyFilters(); });
  });
  if (pagination) {
    pagination.querySelector("[data-page-prev]")?.addEventListener("click", () => { page = Math.max(0, page - 1); applyFilters(); });
    pagination.querySelector("[data-page-next]")?.addEventListener("click", () => { page += 1; applyFilters(); });
  }
  applyFilters();

  const form = root.querySelector("[data-permission-editor]");
  if (!form) return;
  const language = () => root.lang === "en" ? "en" : "pt";
  const selectors = Array.from(form.querySelectorAll("[data-access-level]"));
  const extras = Array.from(form.querySelectorAll("[data-extra-cap]"));
  const save = form.querySelector("[data-save]");
  const cancel = form.querySelector("[data-cancel]");
  const review = form.querySelector("[data-review]");
  const dirtyLabel = form.querySelector("[data-dirty-label]");
  const initial = new Map();
  selectors.forEach(select => {
    const view = select.dataset.viewCurrent === "1";
    const manage = select.dataset.manageCurrent === "1";
    const mode = manage && !view ? "custom" : manage ? "manage" : view ? "view" : "none";
    select.value = Array.from(select.options).some(option => option.value === mode) ? mode : "none";
    initial.set(select, select.value);
  });
  extras.forEach(input => initial.set(input, input.checked));

  function selectedPrimary() {
    const selected = new Set();
    selectors.forEach(select => {
      if (select.value === "view" || select.value === "manage") selected.add(select.dataset.view);
      if (select.value === "manage" && select.dataset.manage) selected.add(select.dataset.manage);
      if (select.value === "custom") {
        if (select.dataset.viewCurrent === "1") selected.add(select.dataset.view);
        if (select.dataset.manageCurrent === "1" && select.dataset.manage) selected.add(select.dataset.manage);
      }
    });
    return selected;
  }
  function currentDesired() {
    const managed = new Set(Array.from(form.querySelectorAll('input[name="managed_capabilities"]')).map(input => input.value));
    const selected = new Set(Array.from(selectedPrimary()).filter(value => managed.has(value)));
    extras.forEach(input => { if (input.checked && managed.has(input.value)) selected.add(input.value); });
    return selected;
  }
  function update() {
    const desired = currentDesired();
    const managed = new Set(Array.from(form.querySelectorAll('input[name="managed_capabilities"]')).map(input => input.value));
    const old = new Set();
    selectors.forEach(select => {
      if (select.dataset.viewCurrent === "1") old.add(select.dataset.view);
      if (select.dataset.manageCurrent === "1" && select.dataset.manage) old.add(select.dataset.manage);
    });
    extras.forEach(input => { if (input.dataset.initial === "1") old.add(input.value); });
    const added = Array.from(desired).filter(value => managed.has(value) && !old.has(value));
    const removed = Array.from(old).filter(value => managed.has(value) && !desired.has(value));
    const dirty = added.length > 0 || removed.length > 0;
    save.disabled = !dirty;
    cancel.disabled = !dirty;
    if (dirtyLabel) dirtyLabel.textContent = dirty ? (language() === "en" ? "Unsaved changes" : "Alterações por guardar") : "";
    if (review) {
      review.hidden = !dirty;
      if (dirty) {
        const lang = language();
        const labels = new Map(Array.from(form.querySelectorAll('[name="managed_capabilities"]')).map(input => [input.value, input.dataset.capabilityLabel || input.value]));
        const title = lang === "en" ? "Review before saving" : "Rever antes de guardar";
        const addLabel = lang === "en" ? "Grant" : "Conceder";
        const removeLabel = lang === "en" ? "Revoke" : "Revogar";
        review.textContent = title + ": " + [added.length ? addLabel + " " + added.map(value => labels.get(value) || value).join(", ") : "", removed.length ? removeLabel + " " + removed.map(value => labels.get(value) || value).join(", ") : ""].filter(Boolean).join(" · ");
      }
    }
  }
  selectors.forEach(select => select.addEventListener("change", update));
  extras.forEach(input => input.addEventListener("change", update));
  cancel?.addEventListener("click", () => {
    selectors.forEach(select => { select.value = initial.get(select); });
    extras.forEach(input => { input.checked = initial.get(input); });
    update();
  });
  form.addEventListener("reset", event => {
    event.preventDefault();
    selectors.forEach(select => { select.value = initial.get(select); });
    extras.forEach(input => { input.checked = initial.get(input); });
    update();
  });
  form.addEventListener("submit", event => {
    update();
    if (save.disabled) { event.preventDefault(); return; }
    const message = language() === "en" ? "Save the reviewed permission changes?" : "Guardar as alterações de permissões revistas?";
    if (!window.confirm(message)) { event.preventDefault(); return; }
    form.querySelectorAll("[data-generated-capability]").forEach(input => input.remove());
    Array.from(selectedPrimary()).filter(capability =>
      form.querySelector(`input[name="managed_capabilities"][value="${CSS.escape(capability)}"]`)
    ).forEach(capability => {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = "capabilities";
      input.value = capability;
      input.dataset.generatedCapability = "true";
      form.appendChild(input);
    });
    save.disabled = true;
    save.textContent = language() === "en" ? "Saving…" : "A guardar…";
  });
  update();
})();
