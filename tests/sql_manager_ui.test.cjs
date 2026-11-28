const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

class Element {
  constructor(dataset = {}) {
    this.dataset = dataset;
    this.listeners = new Map();
    this.disabled = false;
    this.value = "";
    this.open = false;
    this.returnValue = "";
    this.textContent = "";
    this.className = "";
  }

  addEventListener(name, callback, options = {}) {
    const entries = this.listeners.get(name) || [];
    entries.push({callback, once: options.once === true});
    this.listeners.set(name, entries);
  }

  removeEventListener(name, callback) {
    this.listeners.set(name, (this.listeners.get(name) || [])
      .filter(entry => entry.callback !== callback));
  }

  fire(name, event = {}) {
    const entries = [...(this.listeners.get(name) || [])];
    for (const entry of entries) {
      entry.callback({target: this, ...event});
      if (entry.once) this.removeEventListener(name, entry.callback);
    }
  }

  async dispatchSubmit() {
    const callback = this.listeners.get("submit")[0].callback;
    const event = {currentTarget: this, preventDefault() {}};
    const pending = callback(event);
    // Browser Event.currentTarget is cleared as soon as dispatch returns,
    // before an async handler resumes after its fetch.
    event.currentTarget = null;
    await pending;
  }

  showModal() { this.open = true; }
  focus() {}
  reset() { this.resetCount = (this.resetCount || 0) + 1; }
}

function makePage({deleteDb = false, deleteUser = false, createDb = false} = {}) {
  const databaseForm = new Element();
  databaseForm.values = {name: "sql_validation_a_20261128_db1"};
  const userForm = new Element();
  userForm.values = {username: "acct_a_user", password: ""};
  userForm.reset = () => {
    userForm.resetCount = (userForm.resetCount || 0) + 1;
    userForm.values = {username: "", password: ""};
  };
  const notice = new Element();
  const dialog = new Element();
  const message = new Element();
  const label = new Element();
  const input = new Element();
  const accept = new Element();
  const dbButton = new Element({id: "resource-a", name: "acct_a_db"});
  const userButton = new Element({deleteUser: "acct_a_user"});
  const elements = new Map([
    ["database-create", createDb ? databaseForm : null],
    ["user-create", userForm], ["notice", notice],
    ["delete-confirmation", dialog], ["delete-confirm-message", message],
    ["delete-confirm-label", label], ["delete-confirm-input", input],
    ["delete-confirm-accept", accept],
  ]);
  const document = {
    querySelector(selector) {
      return selector === ".sql-manager[data-csrf]"
        ? {dataset: {csrf: "csrf-test", serverId: "server-a", accountId: "account-a"}}
        : null;
    },
    getElementById(id) { return elements.get(id) || null; },
    querySelectorAll(selector) {
      if (selector === "[data-delete-db]") return deleteDb ? [dbButton] : [];
      if (selector === "[data-delete-user]") return deleteUser ? [userButton] : [];
      return [];
    },
  };
  const requests = [];
  const reloads = [];
  const timers = [];
  const context = {
    document,
    FormData: class {
      constructor(form) { this.form = form; }
      get(key) { return this.form.values[key] || ""; }
    },
    fetch: async (url, options) => {
      requests.push({url, options, payload: options.body ? JSON.parse(options.body) : null});
      return {ok: true, json: async () => ({generated_password: "temporary-test-password"})};
    },
    location: {origin: "https://atlas.example.test", reload: () => reloads.push(true)},
    setTimeout: (fn, delay) => timers.push({fn, delay}),
    URL,
    JSON,
    prompt() { throw new Error("native prompt must not be used"); },
    confirm() { throw new Error("native confirm must not be used"); },
  };
  const source = fs.readFileSync(path.join(__dirname, "..", "flare_sql_manager", "static", "sql_manager.js"), "utf8");
  vm.runInNewContext(source, context);
  return {databaseForm, userForm, notice, dialog, message, label, input, accept, dbButton, userButton,
    requests, reloads, timers};
}

test("successful SQL user creation resets the captured form after async completion", async () => {
  const page = makePage();
  await page.userForm.dispatchSubmit();
  assert.equal(page.requests.length, 1);
  assert.equal(page.requests[0].url, "/sql-manager/users");
  assert.equal(page.requests[0].payload.username, "acct_a_user");
  assert.equal(page.userForm.resetCount, 1);
  assert.match(page.notice.textContent, /Utilizador criado/);
  assert.equal(page.notice.className, "notice visible");
});

test("database creation is initialized and sends one CSRF-protected POST", async () => {
  const page = makePage({createDb: true});
  let defaultPrevented = false;
  const submit = page.databaseForm.listeners.get("submit")[0].callback;
  const event = {
    currentTarget: page.databaseForm,
    preventDefault() { defaultPrevented = true; },
  };
  const pending = submit(event);
  event.currentTarget = null;
  await pending;

  assert.equal(defaultPrevented, true);
  assert.equal(page.requests.length, 1);
  assert.equal(page.requests[0].url, "/sql-manager/databases");
  assert.equal(page.requests[0].options.method, "POST");
  assert.equal(page.requests[0].options.headers["X-CSRF-Token"], "csrf-test");
  assert.equal(page.requests[0].options.headers["Content-Type"], "application/json");
  assert.equal(page.requests[0].payload.name, "sql_validation_a_20261128_db1");
  assert.equal(page.requests[0].payload.server_id, "server-a");
  assert.equal(page.requests[0].payload.account_id, "account-a");
  assert.deepEqual(page.reloads, [true]);
});

test("SQL user deletion requires exact typed confirmation and sends the backend confirmation", async () => {
  const page = makePage({deleteUser: true});
  const pending = page.userButton.listeners.get("click")[0].callback();
  assert.equal(page.dialog.open, true);
  assert.match(page.message.textContent, /acct_a_user/);
  page.input.value = "other_user";
  page.input.fire("input");
  assert.equal(page.accept.disabled, true);
  assert.equal(page.requests.length, 0);

  page.input.value = "acct_a_user";
  page.input.fire("input");
  assert.equal(page.accept.disabled, false);
  page.dialog.returnValue = "confirm";
  page.dialog.open = false;
  page.dialog.fire("close");
  await pending;

  assert.equal(page.requests.length, 1);
  assert.equal(page.requests[0].url, "/sql-manager/users/delete");
  assert.equal(page.requests[0].payload.confirm_username, "acct_a_user");
  assert.deepEqual(page.reloads, [true]);
});

test("cancelling database deletion does not call the SQL endpoint", async () => {
  const page = makePage({deleteDb: true});
  const pending = page.dbButton.listeners.get("click")[0].callback();
  assert.equal(page.dialog.open, true);
  page.input.value = "acct_a_db";
  page.input.fire("input");
  assert.equal(page.accept.disabled, false);
  page.dialog.returnValue = "cancel";
  page.dialog.open = false;
  page.dialog.fire("close");
  await pending;

  assert.equal(page.requests.length, 0);
  assert.equal(page.reloads.length, 0);
});

test("database deletion sends the resource's exact typed confirmation", async () => {
  const page = makePage({deleteDb: true});
  const pending = page.dbButton.listeners.get("click")[0].callback();
  page.input.value = "acct_a_db";
  page.input.fire("input");
  assert.equal(page.accept.disabled, false);
  page.dialog.returnValue = "confirm";
  page.dialog.open = false;
  page.dialog.fire("close");
  await pending;

  assert.equal(page.requests.length, 1);
  assert.equal(page.requests[0].url, "/sql-manager/databases/delete");
  assert.equal(page.requests[0].payload.confirm_name, "acct_a_db");
  assert.equal(page.requests[0].payload.resource_id, "resource-a");
  assert.deepEqual(page.reloads, [true]);
});
