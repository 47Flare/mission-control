(() => {
  const button = document.getElementById("language-toggle");
  const root = document.documentElement;
  const choice = document.getElementById("package-choice");
  const custom = document.getElementById("custom-package");
  const preview = document.getElementById("package-feature-preview");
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
    localStorage.setItem("47flare_lang", selected);
    updatePackageFields();
  }

  choice.addEventListener("change", updatePackageFields);
  button.addEventListener("click", () => applyLanguage(root.lang === "en" ? "pt" : "en"));
  updatePackageFields();
  const savedLanguage = localStorage.getItem("47flare_lang");
  if (savedLanguage) applyLanguage(savedLanguage);
})();
