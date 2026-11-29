(() => {
  const root = document.documentElement;
  const main = document.querySelector("main[data-core-section]");
  const button = document.getElementById("language-toggle");
  const language = () => root.lang === "en" ? "en" : "pt";

  if (button && main) {
    const section = main.dataset.coreSection;
    const translations = {
      "Gere contas, utilizadores, associações e permissões. As passwords são escolhidas pelo utilizador através de uma ligação de activação de utilização única.": "Manage accounts, users, memberships and permissions. Users choose their own password using a one-time activation link.",
      "Contas": "Accounts", "Clientes e contas": "Clients and accounts", "Utilizadores": "Users", "Servidores": "Servers", "Permissões": "Permissions", "Auditoria": "Audit",
      "Nome da conta": "Account name", "Criar conta": "Create account", "Estado": "Status", "Acções": "Actions", "Ainda não existem contas.": "No accounts yet.",
      "Registar utilizador pendente": "Register pending user", "Email necessário": "Email required", "Associa o utilizador a uma conta ativa": "Associate the user with an active account", "Convite a ser processado": "Invitation is being processed", "Convite aceite pelo SMTP": "Invitation accepted by SMTP", "Resultado do envio incerto": "Delivery result uncertain", "Último envio recusado": "Last delivery was rejected", "Convite ainda não enviado": "Invitation not sent yet", "Email transacional indisponível": "Transactional email unavailable", "Confirma o email": "Confirm the email", "Associa o utilizador a uma conta ativa e confirma o email": "Associate the user with an active account and confirm the email", "ID interno": "Internal ID", "Autenticação": "Authentication", "Sem email registado": "No email recorded", "Nenhum método associado": "No method linked", "Ainda não existem utilizadores.": "No users yet.",
      "Associações a contas": "Account memberships", "Associar utilizador a conta": "Associate a user with an account", "Utilizador": "User", "Conta": "Account", "Papel": "Role", "Membro": "Member", "Gestor": "Manager", "Associar": "Associate", "Reenviar convite (invalidar anterior)": "Resend invitation (invalidate previous)", "Enviar novo convite (invalidar anterior)": "Send new invitation (invalidate previous)", "Enviar convite da 47Flare": "Send 47Flare invitation", "Remover": "Remove", "Ainda não existem associações.": "No memberships yet.",
      "Nome, apenas para identidade nova": "Name, only for a new identity", "Associar por email": "Associate by email", "Associa por email para reutilizar a identidade global. O nome só é utilizado quando o email ainda não existe. A associação não concede permissões.": "Use email to reuse the global identity. The name is used only when the email does not exist. Association does not grant permissions.", "Recuperar esta identidade como pendente? Não ativa o login nem envia convite.": "Recover this identity as pending? This does not activate login or send an invitation.", "Convite revogado": "Invitation revoked", "Recuperar como pendente": "Recover as pending", "Recuperação requer revisão manual": "Recovery requires manual review", "Revogar convite": "Revoke invitation",
      "Inventário de servidores": "Server inventory", "O registo não liga ao servidor nem concede acesso à máquina.": "Registration does not connect to the server or grant machine access.", "Nome": "Name", "Referência/endereço": "Reference/address", "Notas": "Notes", "Registar servidor": "Register server", "Ainda não existem servidores.": "No servers yet.", "“Ver servidores” permite consultar apenas o inventário da conta concedida. A revogação é verificada em cada pedido.": "“View servers” permits reading inventory only for the granted account. Revocation is checked on every request.",
      "Histórico administrativo": "Administrative history", "Data UTC": "Date UTC", "Actor": "Actor", "Evento": "Event", "Entidade": "Entity", "ID": "ID", "Sem alterações registadas.": "No changes recorded.", "Guardar": "Save", "Desactivar": "Deactivate", "A operação não foi concluída:": "The operation could not be completed:"
    };
    const originalText = new WeakMap();
    const translate = () => {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      for (let node; (node = walker.nextNode());) {
        if (!originalText.has(node)) originalText.set(node, node.nodeValue);
        const original = originalText.get(node);
        const value = original.trim();
        if (translations[value]) node.nodeValue = root.lang === "en"
          ? original.replace(value, translations[value]) : original;
      }
      const labels = { "Nome actualizado": "Updated name", "Email actualizado": "Updated email", "Nome do servidor": "Server name", "Referência": "Reference", "Notas": "Notes" };
      document.querySelectorAll("[aria-label]").forEach((node) => {
        const value = node.getAttribute("aria-label");
        if (labels[value]) node.setAttribute("aria-label", labels[value]);
      });
    };
    button.addEventListener("click", () => {
      if (window.AtlasPreferences) window.AtlasPreferences.set({language:language() === "en" ? "pt-PT" : "en"}).catch(() => {});
    });
    if (section !== "overview") document.getElementById(section)?.scrollIntoView();
    if (language() === "en") translate();
    if (window.AtlasPreferences) window.AtlasPreferences.subscribe((snapshot) => {
      root.lang = snapshot.language;
      translate();
    });
  } else if (button) {
    const applyLanguage = (selected) => {
      const value = selected === "en" ? "en" : "pt";
      root.lang = value === "en" ? "en" : "pt-PT";
      document.querySelectorAll("[data-pt][data-en]").forEach((element) => {
        element.textContent = element.dataset[value];
      });
      button.textContent = value === "en" ? "PT" : "English";
    };
    if (window.AtlasPreferences) {
      applyLanguage(window.AtlasPreferences.current().language);
      window.AtlasPreferences.subscribe((snapshot) => applyLanguage(snapshot.language));
    }
    button.addEventListener("click", () => {
      if (window.AtlasPreferences) window.AtlasPreferences.set({language:language() === "en" ? "pt-PT" : "en"}).catch(() => {});
    });
  }

  document.querySelectorAll("form[data-confirm-pt]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset[language() === "en" ? "confirmEn" : "confirmPt"])) event.preventDefault();
    }, true);
  });
  document.querySelectorAll("form[data-disable-while-pending]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (event.defaultPrevented || form.dataset.submitting) return;
      form.dataset.submitting = "1";
      form.setAttribute("aria-busy", "true");
      const submit = form.querySelector('button[type="submit"],button:not([type])');
      if (submit) {
        submit.disabled = true;
        submit.setAttribute("aria-busy", "true");
        submit.textContent = root.lang === "en" ? "Processing…" : "A processar…";
      }
    });
  });

  document.querySelectorAll("input[data-notification-language]").forEach((input) => {
    if (!input.form) return;
    input.form.addEventListener("submit", () => {
      input.value = language() === "en" ? "en" : "pt";
    });
  });
})();
