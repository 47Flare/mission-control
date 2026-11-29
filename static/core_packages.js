(() => {
  document.querySelectorAll("form[data-package-form]").forEach((form) => {
    const ceilingInputs = [...form.querySelectorAll("[data-ceiling-permission]")];
    const defaultInputs = [...form.querySelectorAll(
      "[data-default-permission], [data-role-default-permission]")];
    const quotaMode = form.querySelector("[data-quota-mode]");
    const quotaValue = form.querySelector("[data-quota-value]");
    const quotaUnit = form.querySelector("[data-quota-unit]");
    const contractField = form.querySelector("[data-contract-terms]");

    function constrainDefaults() {
      const ceiling = new Set(ceilingInputs.filter((input) => input.checked)
        .map((input) => input.dataset.ceilingPermission));
      defaultInputs.forEach((input) => {
        const capability = input.dataset.defaultPermission || input.dataset.roleDefaultPermission;
        input.disabled = !ceiling.has(capability);
        if (input.disabled) input.checked = false;
      });
    }

    function serializeTerms() {
      if (!quotaMode || !contractField) return;
      if (quotaMode.value === "none") {
        contractField.value = "{}";
        return;
      }
      if (quotaMode.value === "custom_per_account") {
        contractField.value = JSON.stringify({storage_quota: {
          mode: "custom_per_account", bytes: null,
          display_unit: quotaUnit?.value || "GB", include_backups: false,
        }});
        return;
      }
      const rawAmount = quotaValue?.value?.trim() || "";
      const amount = rawAmount === "" ? NaN : Number(rawAmount);
      const multiplier = quotaUnit?.value === "GiB" ? 1024 ** 3 : 1_000_000_000;
      const bytes = Math.round(amount * multiplier);
      contractField.value = JSON.stringify({storage_quota: {
        mode: "monitoring_only", bytes,
        display_unit: quotaUnit?.value || "GB", include_backups: false,
      }});
    }

    ceilingInputs.forEach((input) => input.addEventListener("change", constrainDefaults));
    if (quotaMode) quotaMode.addEventListener("change", serializeTerms);
    if (quotaValue) quotaValue.addEventListener("input", serializeTerms);
    if (quotaUnit) quotaUnit.addEventListener("change", serializeTerms);
    form.addEventListener("submit", (event) => {
      constrainDefaults();
      serializeTerms();
      if (quotaMode?.value === "monitoring_only"
          && (!quotaValue.value.trim() || !Number.isFinite(Number(quotaValue.value))
            || Number(quotaValue.value) < 0)) {
        event.preventDefault();
        quotaValue.focus();
      }
    });
    constrainDefaults();
    serializeTerms();
  });
})();
