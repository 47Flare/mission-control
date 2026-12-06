# Matriz de capacidades MCP — expansão operacional

Estado do candidato `codex/mcp-operational-expansion-01` sobre `979f48aba1d07f7ae2671df8ba3269c89da1bd1a`. Este documento descreve código e provas locais/CI; não constitui catálogo ativo, policy host-owned aplicada, instalação em DEV ou autorização de operações sobre clientes.

## Ferramentas MCP Core

| Tool | Versão | Scope | Risco/confirmação | Handler | Estado e cobertura |
|---|---|---|---|---|---|
| `current_identity` | Core API 1.1 | `mcp:read` | leitura; não | `MCPReadAdapter.call` | Disponível no candidato; identidade reduzida a papel/contexto selecionado. |
| `available_accounts` | Core API 1.1 | `mcp:read` | leitura; não | `MCPReadAdapter.call` | Só indica se há contexto escolhido; não enumera contas. |
| `available_services` | Core API 1.1 | `mcp:read` | leitura; não | `_services` | Revalida conta, serviço e permissão efetiva. |
| `effective_permissions` | Core API 1.1 | `mcp:read` | leitura; não | `_permissions` | Só permissões efetivas; testes OAuth existentes. |
| `authorized_resources` | Core API 1.1 | `mcp:read` | leitura; não | `_resources` → Resource Registry | Descoberta já autorizada, limitada a tipos e permissões declarados pelo host. |
| `search_accounts` | MCP 0.3.0 candidate | `mcp:read` + `mcp:admin` | leitura privilegiada; não | `_search_accounts` | Só Superadmin, contas já consentidas e novamente autorizadas; resultados não incluem IDs. Oculta-se de `tools/list` sem `mcp:admin`; testes adicionados. |
| `account_entitlements` | MCP 0.3.0 candidate | `mcp:read` + `mcp:admin` | leitura administrativa; não | `_account_entitlements` → `AdministrationStore.account_package_entitlements` | Apenas conta selecionada, Superadmin e `admin:accounts:view` live; projeção inclui package, versão, capabilities, features e limites numéricos normalizados, sem IDs. Testes sintéticos adicionados. |
| `search_resources` | MCP 0.3.0 candidate | `mcp:read` | leitura; não | `_search_resources` → `PluginResourceRegistryView.search` | Paginação e rótulos via metadata do Registry; cada página repete contexto, serviço e grant por recurso. Teste cobre isolamento A/B. |
| `resolve_resource_reference` | MCP 0.3.0 candidate | `mcp:read` | leitura; não | `_resolve_resource_reference` → `resolve_reference` | Só resolve correspondência exata única; duplicados/nomes parciais pedem esclarecimento. Nunca escolhe por aproximação. |
| Ações dinâmicas de plugins | MCP 0.3.0 candidate | depende da action, sempre `mcp:read` mais scope específico | write/risco alto ou crítico requer confirmação Core | `ActionMCPServer` → catálogo/broker Core → handler | **0 ações ativas no ambiente publicado.** Candidate framework exige catálogo/policy host-owned; não inferir disponibilidade operacional dos testes. |

## Ações de plugins

| Plugin / action ID | Versão | Capability / OAuth | Risco / confirmação | Handler efetivo | Implementação e testes reportados | Estado / dependências |
|---|---:|---|---|---|---|---|
| Servers Manager `servers-manager.hosting.associate_account` | 1.0.0 | `servers-manager:inventory.associate`; `mcp:admin` | critical / privileged obrigatória | handler de associação → capability Core `resource_account_edge_command.apply()` sem argumentos | Candidate source 1.5.17; owner reportou testes de plugin 24 e vertical Core 5 para hosting/site. | Source publicado em branch; requer wheel 1.5.17 reconstruída/pinada e policy host-owned exata. Sem policy ativa. |
| Servers Manager `servers-manager.site.associate_account` | 1.0.0 | igual à anterior; `mcp:admin` | critical / privileged obrigatória | mesmo handler/capability | Mesmo vertical sintético de hosting/site; confirmação CSRF, drift/replay/revogação reportados. | Candidate; não usar wheel 1.5.16: continha a antiga associação de database. |
| SQL Manager `sql-manager.database.associate` | 1.0.0 | `sql-manager:manage`; `mcp:admin` | critical / privileged obrigatória | handler SQL → capability Core no-arg | Owner reportou 27/27 unit+vertical, incluindo isolamento A/B, receipt e recuperação sem segundo apply. | Candidate source `8d0af661…`; branch remota confirmada. O vertical seleciona Core candidate; policy tuple ainda não ativa. |
| Domain Watcher `domain-watcher.domain.associate_account` | 1.0.0 | `domain-watcher:admin`; `mcp:admin` | critical / privileged obrigatória | handler Domain Watcher → capability Core no-arg | Owner reportou 13/13, sem DNS/monitoring. | Candidate source `121c9079…`; depende de policy host-owned exata. |
| Servers Manager database association | removida do source 1.5.17 | — | — | — | — | Removida pelo owner; SQL Manager é a única autoridade de associação para database. A wheel anterior 1.5.16 não é válida para este contrato. |
| Backuper `archives.create` | candidate 1.0.0 | Declarada `backup:view` (inadequada para criação); scope MCP admin conforme candidate | medium / confirmação requerida | `_action_create_site` → `_create_single_archive` | Owner reportou 10 unit + 1 vertical, mas não reexecutados nesta revisão. | Não elegível até criar capability least-privilege `backup:create`, sem mapear grants automaticamente, e retestar Linux. |
| SFTP Manager `sftp-manager.hosting.inventory` | candidate | `sftp-manager:view`; `mcp:read` | low / sem confirmação | handler de inventário | 81 testes + 7 subtestes e 3 verticais Core reportados pelo owner em Windows. | Candidate local limpo `f95b5a9`; remoto não confirmado. Verticais sintéticos, sem OpenSSH real. |
| SFTP Manager `sftp-manager.hosting.create` | candidate | `sftp-manager:create`; `mcp:write` | write / confirmação | handler create → agente SFTP | Mesmo conjunto; timeout fica `unknown` e replay não volta ao agente. | Host-gated, grants/entitlements explícitos; sem Linux/OpenSSH real. |
| SFTP Manager `sftp-manager.access.replace_key`, `sftp-manager.access.revoke` | candidate | `sftp-manager:replace-key` / `sftp-manager:revoke`; `mcp:write` | write / confirmação | handlers do agente SFTP | Chave privada é write-only; isolamento A/B e receipt desconhecido reportados no vertical. | Host-gated; sem integração OpenSSH real. |
| SSL Manager `inventory.by_domain`, `certificate.validity`, `domain.preflight` | 0.1.0 | `ssl-manager:view` / `ssl-manager:diagnose`; leitura | low / sem confirmação | `assistant_inventory`, `assistant_validity`, `assistant_preflight` | 80 unit + 1 vertical Windows reportados; sem prova Linux nesta sessão. | Candidate branch sem upstream remoto confirmado. Falha fechada sem provider DNS/inventário; não oferece emissão/renovação. |
| VHost Manager `discover_configuration` | candidate | `vhost-manager:discover`; scope resource `server`; OAuth scope derivado do read | low/read; sem confirmação | `discover_configuration` | Owner reportou 24 testes locais e vertical repetido após auditoria, com redaction, revogação em voo, falha de sink e ação ocultada sem aprovação. | Worktree suja `ef16bba`; não há CI Linux. Digest de auditoria é SHA-256 estável e ainda requer revisão Atlas; não cria/altera/elimina vhosts. |
| Ticker `ticket.list`, `ticket.get`, `ticket.history`, `ticket.thread` | 1.4.9 candidate | `ticker:view`; account-scoped; `mcp:read` | read/sem confirmação | handlers Ticker resolvem número dentro da conta Core; thread exclui notas internas | Candidate `a2172281…`; 136 testes locais reportados, incluindo PluginManager/broker/CSRF/A-B. Linux CI adicionada nesta branch e pendente. | Source publicado na branch `agent/ticker-mcp-expansion`; dependem de aprovação Core host antes de aparecerem. |
| Ticker `ticket.create`, `ticket.reply` | 1.4.9 candidate | `ticker:create` / `ticker:reply`; `mcp:write` | write/confirmation Core | handlers com receipt durável; resposta só na thread Dashboard, sem email/outbox | Mesmo vertical sintético de 136 testes; Linux CI pendente. | Host-gated; nenhuma allowlist real ativa. |
| Ticker `ticket.update`, `ticket.assign_to_self`, `ticket.unassign` | declarations presentes, fora do catálogo candidate | `ticker:manage`; `mcp:admin` | write/confirmation | handlers não elegíveis neste recorte account-scoped | Não contam entre as seis ações elegíveis nem foram testadas no novo vertical. | Não disponibilizar sem serviço/grant Registry e aprovação host exatos. |
| Maily `domains.list`, `mailboxes.list`, `domain.diagnostics` | candidate `feature/maily-assistant-actions@6c7da5b` | permissões de leitura do plugin; `mcp:read` | read/sem confirmação | handlers declarados | 180 testes sintéticos Windows passaram, reportados pelo owner. | Worktree suja, sem upstream confirmado; `mailboxes.list` schema espera `address`, handler devolve `mailbox_ref`; sem runner Linux. |
| Maily quota/suspend/reactivate/alias create+remove/mailbox delete | candidate | `email:manage`; `mcp:write` ou `mcp:delete` para eliminação | write/confirmation obrigatória | handlers candidatos do diário Maily | Testes usam provider descartável, não provider real. | Allowlist vazia; schema divergente e ref remota/Linux não confirmados. |
| Accounting `receivables.list`, `receivables.aging`, `billing.summary` | candidate `feature/accounting-assistant-actions@a3fcc78` | `accounting:read`; `mcp:read` | read/sem confirmação | handlers de ledger | 9 testes focados foram reportados localmente; sem CI/vertical independente atual. | Worktree suja, sem ref remota confirmada; contrato Core/policy não fechado. |
| Accounting `receivables.create`, `receivables.reverse`, `payments.record`, `payments.confirm_report`, `payments.reject_report` | candidate | `accounting:manage` / `accounting:payments_manage`; `mcp:write` ou `mcp:admin` | write/alto-crítico; confirmação | `post_entry`, `reverse_entry`, `record_payment`, confirmação/rejeição de relatório | Há integração com operações reais do serviço candidate; quatro testes de notification API falham com Core candidate incompatível. | Confirm/reject ainda sem receipt idempotente explícito após perda de resposta; sem ativação nem remote/source freeze. |

## Capacidades Core pedidas e lacunas

| Capacidade | Estado neste candidato |
|---|---|
| Pesquisa de contas/clientes | Implementada como `search_accounts`, apenas para Superadmin com `mcp:admin`, sobre contas já consentidas; nomes sem IDs. Criação de clientes não exposta. |
| Packages e entitlements | `account_entitlements` implementada para Superadmin na conta selecionada, com `mcp:admin` e revalidação live de `admin:accounts:view`. Devolve package/version, capabilities, features e limites numéricos de serviço normalizados; não devolve IDs. |
| Serviços | `available_services` lista serviços ativos já autorizados no contexto selecionado. |
| Permissões efetivas | `effective_permissions` revalida permissões no Core. |
| Recursos | Descoberta existente mais pesquisa/paginação e resolução segura por Registry; sem enumeração cross-account. |
| Associação de recursos | Quatro ações tipadas existem como candidates de source/policy. Nenhuma está disponível no catálogo live; confirmação Core e grants em ambas as contas continuam obrigatórios. |
| Referências ambíguas | Resolução exata e única; duplicados retornam estado ambíguo, parcial retorna sugestões autorizadas para o mesmo contexto. |
| Criação de clientes/serviços | Não implementada na superfície MCP atual; requer operação Core-owned com autorização e confirmação próprias, não endpoint direto nem segundo sistema de autorização. |

## Contagem operacional

- **MCP candidate nesta branch:** 9 ferramentas estáticas de leitura (7 disponíveis a `mcp:read`; `search_accounts` e `account_entitlements` só aparecem com `mcp:admin`).
- **Ambiente publicado observado antes desta tranche:** runtime anterior read-only de cinco ferramentas; esta branch não foi instalada.
- **Ações dinâmicas efetivamente disponíveis em DEV:** 0. O catálogo/allowlist e as quatro policies de associação continuam desligados.
- **Candidatas de associação com owner/action identificados:** 4 (hosting, site, database via SQL Manager, domain). Isso não equivale a ferramentas executáveis no host.
- **Outros plugins nesta matriz:** candidatos não contam como disponíveis até source limpo, handler real, CI Linux e tuple/policy aprovados.

Validação Linux do SHA `6be361d72a5bff3f5ddad6d08fdb88005d45c34c` (run 47591854285): Core/MCP 237 testes + 21 subtestes; Servers Manager 29; SQL Manager 27; Domain Watcher 13. Os SHAs dos três candidates foram verificados antes dos verticais. A suite local Core neste checkout passou 234, ignorou 3 e passou 21 subtestes. Nenhum teste consultou recursos reais. `archive_hash_attested=false` e a separação Core → Gateway → Host Lifecycle são independentes: este branch não implementa nem substitui Host Lifecycle, não instala MCP 0.3.0 e não altera CT100/CT47000.

## Fronteira Host Lifecycle

Esta branch e `origin/codex/host-bootstrap-lifecycle-02` partilham a base `9c34e5847a6b805fb39b44da381db2f87691a4e9` e depois divergem. A branch Lifecycle tem, entre outros, `4819ddd` (validação do predecessor `current`), `434a5b9` (recovery com symlink relativo) e `774fe38` (limpeza de staging). Não foram integrados aqui. O trabalho MCP atual altera a consulta/descoberta do Core, não o dispatcher Host Lifecycle. Antes da convergência, rever separadamente: formato de autorização Core para host, identidade mTLS do peer, catálogo de release/SHA, uso do mesmo lock global, envelope/ledger/outbox, e receipt MCP 0.3.0. O workflow desta branch não valida o Gateway nem o Host Lifecycle; não declarar o vertical Core→Gateway→Host Lifecycle concluído.
