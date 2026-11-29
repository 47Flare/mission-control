"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

class Element {
  constructor(dataset = {}) {
    this.dataset = dataset;
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.required = false;
    this.value = "";
    this.textContent = "";
    this.listeners = {};
  }
  addEventListener(name, callback) {
    (this.listeners[name] ||= []).push(callback);
  }
  fire(name) {
    for (const callback of this.listeners[name] || []) callback();
  }
}

const plan = new Element({
  featureLabels: JSON.stringify({mail: ["Mail", "Mail"]}),
});
plan.value = "pkg_plan_a_v3";
plan.selectedOptions = [{dataset: {
  features: JSON.stringify(["mail"]),
  capabilities: JSON.stringify(["email:view", "email:manage"]),
  defaultPermissions: JSON.stringify(["email:view", "email:manage"]),
  defaultServiceKeys: JSON.stringify(["maily.email", "sql-manager.sql"]),
  contractTerms: JSON.stringify({storage_quota: {
    mode: "monitoring_only", bytes: 50_000_000_000, display_unit: "GB",
  }}),
}}];
const defaultRows = ["email:view", "email:manage", "sql-manager:sql-write"]
  .map(permission => new Element({permission}));
const services = ["maily.email", "sql-manager.sql"]
  .map(serviceKey => new Element({serviceKey}));
const quotaValue = new Element();
const quotaUnit = new Element();
const defaultsJson = new Element();
const defaultsExplicit = new Element();
const termsJson = new Element();
const termsExplicit = new Element();
const servicesExplicit = new Element();
const custom = new Element();
custom.querySelectorAll = () => [];
const preview = new Element();
const packageDefaults = new Element();
const customerForm = new Element();
const elements = new Map([
  ["language-toggle", null], // This page's shell has no language button.
  ["package-choice", plan],
  ["custom-package", custom],
  ["package-feature-preview", preview],
  ["package-defaults", packageDefaults],
  ["default-permissions-json", defaultsJson],
  ["default-permissions-explicit", defaultsExplicit],
  ["contract-terms-json", termsJson],
  ["contract-terms-explicit", termsExplicit],
  ["service-selection-explicit", servicesExplicit],
  ["contract-quota-value", quotaValue],
  ["contract-quota-unit", quotaUnit],
  ["customer-create-form", customerForm],
  ["customer-search", null],
  ["show-lab-services", null],
]);

const document = {
  documentElement: {lang: "pt-PT"},
  getElementById: id => elements.get(id) || null,
  querySelectorAll(selector) {
    if (selector === ".package-default-permission"
        || selector === ".package-default-permission, .custom-default-permission") return defaultRows;
    if (selector === "[data-ceiling-permission]") return [];
    if (selector === 'input[name="service_ids"]'
        || selector === 'input[name="service_ids"][data-service-key]') return services;
    return [];
  },
};

const source = fs.readFileSync("static/core_customers.js", "utf8");
const template = fs.readFileSync("templates/core_customers.html", "utf8");
assert.match(
  template,
  /<\/section>\s*<\/div>\s*<h2[^>]*data-pt="3\. Serviços da conta"/,
  "the prepared-package form fields must be outside the hidden custom-package panel",
);
assert.match(
  template,
  /<\/div><script src="\/dashboard\/core-customers\.js/,
  "the custom-package panel must close before the form and submit control close",
);
vm.runInNewContext(source, {document, localStorage: {getItem: () => null, setItem() {}}});

assert.equal(custom.hidden, true, "a package should replace the custom form");
assert.equal(preview.hidden, false, "the selected package should show its feature preview");
assert.equal(packageDefaults.hidden, false, "the selected package should show grant defaults");
assert.equal(defaultRows[0].checked, true);
assert.equal(defaultRows[1].checked, true);
assert.equal(defaultRows[2].checked, false, "out-of-ceiling defaults must not be applied");
assert.equal(defaultRows[2].disabled, true);
assert.deepEqual(JSON.parse(defaultsJson.value), ["email:manage", "email:view"]);
assert.equal(services.every(service => service.checked), true);
assert.equal(quotaValue.value, "50");
assert.deepEqual(JSON.parse(termsJson.value), {
  storage_quota: {mode: "monitoring_only", bytes: 50_000_000_000,
    display_unit: "GB", include_backups: false},
});

defaultRows[0].checked = false;
defaultRows[0].fire("change");
assert.deepEqual(JSON.parse(defaultsJson.value), ["email:manage"]);
assert.equal(defaultsExplicit.value, "1");
plan.fire("change");
assert.deepEqual(JSON.parse(defaultsJson.value), ["email:manage", "email:view"]);
assert.equal(defaultsExplicit.value, "0", "reselecting the plan restores its defaults");

console.log("core_customers.js package-defaults smoke: passed");
