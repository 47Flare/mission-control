(() => {
  const button = document.getElementById("language-toggle");
  const root = document.documentElement;
  const choice = document.getElementById("package-choice");
  const custom = document.getElementById("custom-package");
  const preview = document.getElementById("package-feature-preview");
  const packageDefaults = document.getElementById("package-defaults");
  const defaultPermissionsJson = document.getElementById("default-permissions-json");
  const defaultsExplicit = document.getElementById("default-permissions-explicit");
  const contractTermsJson = document.getElementById("contract-terms-json");
  const contractExplicit = document.getElementById("contract-terms-explicit");
  const servicesExplicit = document.getElementById("service-selection-explicit");
  const quotaValue = document.getElementById("contract-quota-value");
  const quotaUnit = document.getElementById("contract-quota-unit");
  const customerForm = document.getElementById("customer-create-form");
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
  // The package selector must work independently of the optional language
  // toggle. Some Core shells do not render that control on this page.
  if (!choice || !custom || !preview) return;

  const featureLabels = JSON.parse(choice.dataset.featureLabels || "{}");

  function updatePackageFields(resetChoices = false) {
    const isCustom = choice.value === "__custom__";
    custom.hidden = !isCustom;
    preview.hidden = isCustom;
    if (packageDefaults) packageDefaults.hidden = isCustom;
    custom.querySelectorAll("input").forEach((input) => {
      input.required = isCustom && input.name === "custom_package_name";
      input.disabled = !isCustom;
    });
    if (!isCustom) {
      const option = choice.selectedOptions[0];
      const keys = JSON.parse(option.dataset.features || "[]");
      const capabilities = new Set(JSON.parse(option.dataset.capabilities || "[]"));
      const defaults = new Set(JSON.parse(option.dataset.defaultPermissions || "[]"));
      document.querySelectorAll(".package-default-permission").forEach((input) => {
        if (resetChoices) input.checked = defaults.has(input.dataset.permission);
        input.disabled = !capabilities.has(input.dataset.permission);
      });
      const languageIndex = root.lang === "en" ? 1 : 0;
      const labels = keys.map((key) => featureLabels[key]?.[languageIndex] || key);
      preview.textContent = labels.length
        ? `${root.lang === "en" ? "Included features: " : "Funcionalidades incluídas: "}${labels.join(", ")}`
        : (root.lang === "en" ? "This package has no listed features." : "Este pacote não tem funcionalidades listadas.");
      const contract = JSON.parse(option.dataset.contractTerms || "{}");
      const quota = contract.storage_quota;
      quotaValue.required = quota?.mode === "custom_per_account";
      if (resetChoices && quota && quota.mode === "monitoring_only" && Number.isInteger(quota.bytes)) {
        const divisor = quota.display_unit === "GiB" ? 1024 ** 3 : 1_000_000_000;
        quotaValue.value = String(quota.bytes / divisor);
        quotaUnit.value = quota.display_unit;
      } else if (resetChoices) {
        quotaValue.value = "";
        quotaUnit.value = quota?.display_unit === "GiB" ? "GiB" : "GB";
      }
      const serviceKeys = new Set(JSON.parse(option.dataset.defaultServiceKeys || "[]"));
      if (resetChoices) document.querySelectorAll('input[name="service_ids"][data-service-key]').forEach((input) => {
        input.checked = serviceKeys.has(input.dataset.serviceKey);
      });
    } else {
      quotaValue.required = false;
      if (resetChoices) {
        document.querySelectorAll(".custom-default-permission").forEach((input) => {
          input.checked = false;
          input.disabled = false;
        });
        quotaValue.value = "";
        quotaUnit.value = "GB";
        document.querySelectorAll('input[name="service_ids"][data-service-key]').forEach((input) => {
          input.checked = false;
        });
      }
    }
    updateDefaultPermissions();
    updateContractTerms();
  }

  function updateDefaultPermissions() {
    const isCustom = choice.value === "__custom__";
    const inputs = [...document.querySelectorAll(isCustom
      ? ".custom-default-permission" : ".package-default-permission")];
    if (isCustom) {
      const ceiling = new Set([...document.querySelectorAll("[data-ceiling-permission]:checked")]
        .map((input) => input.dataset.ceilingPermission));
      inputs.forEach((input) => {
        input.disabled = !ceiling.has(input.dataset.permission);
        if (input.disabled) input.checked = false;
      });
    }
    defaultPermissionsJson.value = JSON.stringify(inputs
      .filter((input) => input.checked && !input.disabled)
      .map((input) => input.dataset.permission).sort());
  }

  function updateContractTerms() {
    let contract = {};
    const current = choice.value === "__custom__" ? null : choice.selectedOptions[0];
    const preset = current ? JSON.parse(current.dataset.contractTerms || "{}") : {};
    const presetQuota = preset.storage_quota;
    if (quotaValue.value !== "") {
      const value = Number(quotaValue.value);
      const multiplier = quotaUnit.value === "GiB" ? 1024 ** 3 : 1_000_000_000;
      const bytes = Math.round(value * multiplier);
      if (Number.isSafeInteger(bytes) && bytes >= 0) {
        contract = {storage_quota: {mode: "monitoring_only", bytes,
          display_unit: quotaUnit.value, include_backups: false}};
      }
    } else if (presetQuota?.mode === "custom_per_account") {
      contract = {storage_quota: {mode: "custom_per_account", bytes: null,
        display_unit: quotaUnit.value, include_backups: false}};
    }
    contractTermsJson.value = JSON.stringify(contract);
  }

  function applyLanguage(language) {
    const selected = language === "en" ? "en" : "pt";
    root.lang = selected === "en" ? "en" : "pt-PT";
    document.querySelectorAll("[data-pt][data-en]").forEach((element) => {
      element.textContent = element.dataset[selected];
    });
    if (button) button.textContent = selected === "en" ? "PT" : "English";
    localStorage.setItem("47flare_lang", selected);
    updatePackageFields();
  }

  choice.addEventListener("change", () => updatePackageFields(true));
  document.querySelectorAll(".package-default-permission, .custom-default-permission")
    .forEach((input) => input.addEventListener("change", () => {
      if (defaultsExplicit) defaultsExplicit.value = "1";
      updateDefaultPermissions();
    }));
  document.querySelectorAll("[data-ceiling-permission]").forEach((input) =>
    input.addEventListener("change", updateDefaultPermissions));
  if (quotaValue) quotaValue.addEventListener("input", () => {
    if (contractExplicit) contractExplicit.value = "1";
    updateContractTerms();
  });
  if (quotaUnit) quotaUnit.addEventListener("change", () => {
    if (contractExplicit) contractExplicit.value = "1";
    updateContractTerms();
  });
  document.querySelectorAll('input[name="service_ids"]').forEach((input) =>
    input.addEventListener("change", () => {
      if (servicesExplicit) servicesExplicit.value = "1";
    }));
  choice.addEventListener("change", () => {
    if (defaultsExplicit) defaultsExplicit.value = "0";
    if (contractExplicit) contractExplicit.value = "0";
    if (servicesExplicit) servicesExplicit.value = "0";
  });
  if (customerForm) customerForm.addEventListener("submit", () => {
    updateDefaultPermissions();
    updateContractTerms();
  });
  if (button) button.addEventListener("click", () => applyLanguage(root.lang === "en" ? "pt" : "en"));
  updatePackageFields(true);
  const savedLanguage = localStorage.getItem("47flare_lang");
  if (savedLanguage) applyLanguage(savedLanguage);
})();
