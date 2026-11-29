(() => {
  const button = document.getElementById("language-toggle");
  const root = document.documentElement;
  const choice = document.getElementById("package-choice");
  const custom = document.getElementById("custom-package");
  const preview = document.getElementById("package-feature-preview");
  const search = document.getElementById("customer-search");
  const showLab = document.getElementById("show-lab-services");
  if (showLab) {
    const cards = [...document.querySelectorAll(".service-card[data-laboratory]")];
    const empty = document.getElementById("lab-services-empty");
    const updateServices = () => {
      let visibleLab = 0;
      cards.forEach((card) => {
        const isLab = card.dataset.laboratory === "true";
        card.hidden = isLab && !showLab.checked;
        if (isLab) visibleLab += 1;
      });
      if (empty) empty.hidden = !showLab.checked || visibleLab > 0;
    };
    showLab.addEventListener("change", updateServices);
    updateServices();
  }
  if (search) {
    const cards = [...document.querySelectorAll("[data-customer-name]")];
    const empty = document.getElementById("customer-empty-filter");
    search.addEventListener("input", () => {
      const query = search.value.trim().toLocaleLowerCase();
      let shown = 0;
      cards.forEach((card) => {
        const match = card.dataset.customerName.includes(query);
        card.hidden = !match;
        if (match) shown += 1;
      });
      if (empty) empty.hidden = shown !== 0;
    });
  }
  const simplePlan = document.getElementById("simple-plan-form");
  if (simplePlan) {
    simplePlan.addEventListener("submit", () => {
      const limits = {};
      const count = (key, inputName) => {
        const value = simplePlan.querySelector(`[data-limit="${inputName}"]`).value;
        if (value !== "") limits[key] = { value: Number(value), unit: "count" };
      };
      count("mailboxes", "mailboxes");
      count("databases", "databases");
      count("sql_users", "sql-users");
      const storage = simplePlan.querySelector('[data-limit="mail-storage"]').value;
      const serviceLimits = {};
      if (limits.mailboxes || storage !== "") {
        serviceLimits["maily.email"] = {};
        if (limits.mailboxes) serviceLimits["maily.email"].mailboxes = limits.mailboxes;
        if (storage !== "") serviceLimits["maily.email"].storage = {
          value: Math.round(Number(storage) * 1024 ** 3), unit: "bytes",
        };
      }
      if (limits.databases || limits.sql_users) {
        serviceLimits["sql-manager.sql"] = {};
        if (limits.databases) serviceLimits["sql-manager.sql"].databases = limits.databases;
        if (limits.sql_users) serviceLimits["sql-manager.sql"].sql_users = limits.sql_users;
      }
      simplePlan.querySelector('[name="service_limits"]').value = JSON.stringify(serviceLimits);
    });
  }
  if (!button || !choice || !custom || !preview) return;

  const featureLabels = JSON.parse(choice.dataset.featureLabels || "{}");

  function updatePackageFields() {
    const isCustom = choice.value === "__custom__";
    custom.hidden = !isCustom;
    preview.hidden = isCustom;
    custom.querySelectorAll("input").forEach((input) => {
      input.required = isCustom && input.name === "custom_package_name";
      input.disabled = !isCustom;
    });
    if (!isCustom) {
      const option = choice.selectedOptions[0];
      const keys = JSON.parse(option.dataset.features || "[]");
      const languageIndex = root.lang === "en" ? 1 : 0;
      const labels = keys.map((key) => featureLabels[key]?.[languageIndex] || key);
      preview.textContent = labels.length
        ? `${root.lang === "en" ? "Included features: " : "Funcionalidades incluídas: "}${labels.join(", ")}`
        : (root.lang === "en" ? "This package has no listed features." : "Este pacote não tem funcionalidades listadas.");
    }
  }

  function applyLanguage(language) {
    const selected = language === "en" ? "en" : "pt";
    root.lang = selected === "en" ? "en" : "pt-PT";
    document.querySelectorAll("[data-pt][data-en]").forEach((element) => {
      element.textContent = element.dataset[selected];
    });
    button.textContent = selected === "en" ? "PT" : "English";
    updatePackageFields();
  }

  choice.addEventListener("change", updatePackageFields);
  button.addEventListener("click", () => {
    if (window.AtlasPreferences) window.AtlasPreferences.set({language:root.lang === "en" ? "pt-PT" : "en"}).catch(() => {});
  });
  updatePackageFields();
  if (window.AtlasPreferences) {
    applyLanguage(window.AtlasPreferences.current().language);
    window.AtlasPreferences.subscribe((snapshot) => applyLanguage(snapshot.language));
  }
})();
