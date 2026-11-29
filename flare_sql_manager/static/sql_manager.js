(() => {
  const root = document.querySelector(".sql-manager[data-csrf]");
  if (!root) return;
  const csrf = root.dataset.csrf || "";
  const serverId = root.dataset.serverId || "";
  const accountId = root.dataset.accountId || "";
  const notice = document.getElementById("notice");
  const translate = value => window.AtlasPreferences && typeof window.AtlasPreferences.translate === "function"
    ? window.AtlasPreferences.translate(value) : value;
  const deleteDialog = document.getElementById("delete-confirmation");
  const deleteMessage = document.getElementById("delete-confirm-message");
  const deleteLabel = document.getElementById("delete-confirm-label");
  const deleteInput = document.getElementById("delete-confirm-input");
  const deleteAccept = document.getElementById("delete-confirm-accept");
  const show = (text, error = false) => {
    if (!notice) return;
    notice.textContent = translate(text);
    notice.className = `notice visible${error ? " error" : ""}`;
  };
  async function call(url, method, payload) {
    if (method === "GET" && serverId) {
      const scoped = new URL(url, location.origin);
      if (scoped.pathname.startsWith("/sql-manager/")) scoped.searchParams.set("server_id", serverId);
      if (accountId) scoped.searchParams.set("account_id", accountId);
      url = scoped.pathname + scoped.search;
    } else if (payload && typeof payload === "object" && serverId) {
      payload = {...payload, server_id:serverId, ...(accountId ? {account_id:accountId} : {})};
    }
    const response = await fetch(url, {
      method,
      credentials: "same-origin",
      headers: {"Content-Type":"application/json", "X-CSRF-Token":csrf},
      body: payload === undefined ? undefined : JSON.stringify(payload),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || `http_${response.status}`);
    return result;
  }
  function confirmDelete(message, label, expected) {
    if (!deleteDialog || !deleteMessage || !deleteLabel || !deleteInput || !deleteAccept
        || typeof deleteDialog.showModal !== "function" || deleteDialog.open) {
      show("Não foi possível abrir a confirmação de eliminação.", true);
      return Promise.resolve(false);
    }
    return new Promise(resolve => {
      deleteMessage.textContent = translate(message);
      deleteLabel.textContent = translate(`Escreva exatamente ${label} para confirmar:`);
      deleteInput.value = "";
      deleteAccept.disabled = true;
      deleteDialog.returnValue = "";
      const updateConfirmation = () => {
        deleteAccept.disabled = deleteInput.value !== expected;
      };
      const finishConfirmation = () => {
        const accepted = deleteDialog.returnValue === "confirm"
          && deleteInput.value === expected;
        deleteInput.removeEventListener("input", updateConfirmation);
        deleteDialog.removeEventListener("close", finishConfirmation);
        deleteInput.value = "";
        resolve(accepted);
      };
      deleteInput.addEventListener("input", updateConfirmation);
      deleteDialog.addEventListener("close", finishConfirmation, {once:true});
      try {
        deleteDialog.showModal();
        deleteInput.focus();
      } catch (_error) {
        deleteInput.removeEventListener("input", updateConfirmation);
        deleteDialog.removeEventListener("close", finishConfirmation);
        show("Não foi possível abrir a confirmação de eliminação.", true);
        resolve(false);
      }
    });
  }
  document.getElementById("database-create")?.addEventListener("submit", async event => {
    event.preventDefault();
    try { await call("/sql-manager/databases", "POST", {name:new FormData(event.currentTarget).get("name")}); location.reload(); }
    catch (error) { show(error.message, true); }
  });
  document.querySelectorAll("[data-delete-db]").forEach(button => button.addEventListener("click", async () => {
    const name = button.dataset.name;
    if (!await confirmDelete(`A base de dados ${name} será eliminada permanentemente.`,
      `o nome da base de dados ${name}`, name)) return;
    try { await call("/sql-manager/databases/delete", "POST", {resource_id:button.dataset.id, confirm_name:name}); location.reload(); }
    catch (error) { show(error.message, true); }
  }));
  document.getElementById("user-create")?.addEventListener("submit", async event => {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    try { const result = await call("/sql-manager/users", "POST", {username:form.get("username"), password:form.get("password") || undefined});
      show(result.generated_password ? `Utilizador criado. Password apresentada agora, guarde-a: ${result.generated_password}` : "Utilizador criado.");
      formElement.reset(); setTimeout(() => location.reload(), 15000);
    } catch (error) { show(error.message, true); }
  });
  document.querySelectorAll("[data-rotate-user]").forEach(button => button.addEventListener("click", async () => {
    const username = button.dataset.rotateUser;
    if (!confirm(`Gerar nova password para ${username}?`)) return;
    try { const result = await call("/sql-manager/users/password", "POST", {username}); show(`Nova password de ${username}; guarde-a agora: ${result.generated_password}`); setTimeout(() => location.reload(), 15000); }
    catch (error) { show(error.message, true); }
  }));
  document.querySelectorAll("[data-delete-user]").forEach(button => button.addEventListener("click", async () => {
    const username = button.dataset.deleteUser;
    if (!await confirmDelete(`O utilizador SQL ${username} será eliminado permanentemente.`,
      `o nome de utilizador ${username}`, username)) return;
    try { await call("/sql-manager/users/delete", "POST", {username, confirm_username:username}); location.reload(); }
    catch (error) { show(error.message, true); }
  }));
  const privilegeForm = document.getElementById("privilege-form");
  const privilegePayload = () => {
    if (!privilegeForm) return null;
    const form = new FormData(privilegeForm);
    return {username:form.get("username"), database:form.get("database"), privileges:form.getAll("privileges")};
  };
  document.getElementById("read-privileges")?.addEventListener("click", async () => {
    const value = privilegePayload(); if (!value) return;
    try { const data = await call(`/sql-manager/privileges?username=${encodeURIComponent(value.username)}&database=${encodeURIComponent(value.database)}`, "GET");
      privilegeForm.querySelectorAll('[name="privileges"]').forEach(box => box.checked = data.privileges.includes(box.value)); show(`Privilégios atuais: ${data.privileges.join(", ") || "nenhum"}`);
    } catch (error) { show(error.message, true); }
  });
  privilegeForm?.addEventListener("submit", async event => {
    event.preventDefault(); try { await call("/sql-manager/privileges", "POST", {...privilegePayload(), replace:true}); show("Privilégios atualizados."); }
    catch (error) { show(error.message, true); }
  });
  document.getElementById("revoke-privileges")?.addEventListener("click", async () => {
    const value = privilegePayload(); if (!value || !confirm(`Revogar privilégios de ${value.username} em ${value.database}?`)) return;
    try { await call("/sql-manager/privileges", "DELETE", value); privilegeForm.querySelectorAll('[name="privileges"]').forEach(box => box.checked = false); show("Acessos revogados."); }
    catch (error) { show(error.message, true); }
  });
  document.getElementById("diagnostic")?.addEventListener("click", async () => {
    const output = document.getElementById("diagnostic-result"); output.textContent = "A verificar…";
    try { const result = await call("/sql-manager/admin/diagnostic", "POST", {}); output.textContent = `Ligação OK · ${result.server_id} · ${result.tls_version || "TLS ativo"} · ${result.tls_cipher || ""}`; }
    catch (error) { output.textContent = `Falha de ligação: ${error.message}`; }
  });
})();
