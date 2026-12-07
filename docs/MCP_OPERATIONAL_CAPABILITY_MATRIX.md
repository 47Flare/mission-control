# Matriz de capacidades MCP — expansão operacional

Código integrado em `codex/mcp-expansion-host-lifecycle-integration`, HEAD de código testado `c3a1ed94be28b8a3e54e5d5b2d13198032580eef`, baseado na composição de expansão `5b0f7846ebabd38581cbf29b83c8b103e6f53040` + Host Lifecycle `774fe382c1dd5f14b3ca57f7e96aa09528f6cd73`. MCP Expansion Linux #18 e Host Lifecycle Linux #37 passaram nesse mesmo SHA. Este documento descreve código e provas sintéticas; não constitui catálogo ativo, policy host-owned aplicada, instalação em DEV ou autorização de operações sobre clientes.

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
| Servers Manager `servers-manager.hosting.associate_account` | 1.0.0 | `servers-manager:inventory.associate`; `mcp:admin` | critical / privileged obrigatória | handler de associação → capability Core `resource_account_edge_command.apply()` sem argumentos | Source 1.5.17 `082668a` (composition CI #18); 24 testes focados + 5 Core/MCP verticais locais. CI Linux #18: conjunto Servers 29/29. | Source remoto confirmado; requer wheel 1.5.17 reconstruída/pinada e policy host-owned exata. Sem policy ativa. |
| Servers Manager `servers-manager.site.associate_account` | 1.0.0 | igual à anterior; `mcp:admin` | critical / privileged obrigatória | mesmo handler/capability | Verticais sintéticos de confirmação CSRF, drift/replay/revogação; CI Linux #18, conjunto Servers 29/29. | Não usar wheel 1.5.16: continha a antiga associação de database. Sem policy ativa. |
| SQL Manager `sql-manager.database.associate` | 1.0.0 | `sql-manager:manage`; `mcp:admin` | critical / privileged obrigatória | handler SQL → capability Core no-arg | CI Linux #18, SQL 27/27, incluindo OAuth/CSRF e isolamento A/B. | Source `a3dbaef` publicado e limpo; policy tuple não ativa. |
| Domain Watcher `domain-watcher.domain.associate_account` | 1.0.0 | `domain-watcher:admin`; `mcp:admin` | critical / privileged obrigatória | handler Domain Watcher → capability Core no-arg | CI Linux #18, Domain 13/13; sem DNS/monitoring. | Source `121c9079…`; policy host-owned não ativa. |
| Servers Manager database association | removida do source 1.5.17 | — | — | — | — | Removida pelo owner; SQL Manager é a única autoridade de associação para database. A wheel anterior 1.5.16 não é válida para este contrato. |
| Backuper `archives.create` | 1.0.0 candidate `f06114e` | `backup:create`; `mcp:write` | medium/write, confirmação Core obrigatória | `_action_create_site` → `_create_single_archive`; ArtifactStore receipt resolver reconciliado pelo coordinator Core | CI Linux #16: 17/17 action + crash recovery + Core vertical; perda de ack pós-efeito reconcilia sem segundo archive/dispatch. | Source pinned; grant `backup:create` é explícito e não herdado de `backup:view`. |
| SFTP Manager `sftp-manager.hosting.inventory` | candidate `8c4ba468`, package 0.3.6 | `sftp-manager:view`; `mcp:read` | low / sem confirmação | `hosting.inventory` declara e recebe contexto v1; handler valida lease antes/depois da leitura | Owner Linux CI `47640775966` e M4 Linux CI #20: OAuth HTTP/Core/PluginManager; A permitida e B negada antes de consultar repositório. | Só inventário read-only; sem agente OpenSSH real. |
| SFTP Manager `sftp-manager.hosting.create`, `sftp-manager.access.replace_key`, `sftp-manager.access.revoke` | candidate | `sftp-manager:create` / `sftp-manager:replace-key` / `sftp-manager:revoke`; `mcp:write` | write / confirmação | Handlers de escrita do agente SFTP | Sem dispatch aprovado no Core v1; não incluídos no catálogo executável. | Precisam de API Core scoped para permissão/quota e vertical por ação. Não contar como executáveis. |
| SSL Manager `inventory.by_domain`, `certificate.validity`, `domain.preflight` | 0.1.0 | `ssl-manager:view` / `ssl-manager:diagnose`; leitura | low / sem confirmação | `assistant_inventory`, `assistant_validity`, `assistant_preflight` | Source commit `d23fef9`; CI Linux #16: 81/81 passou. | Sem provider DNS/inventário os handlers falham fechados; não oferece emissão/renovação/revogação. |
| VHost Manager `vhost-manager.discover_configuration` | candidate `204a540` | `vhost-manager:discover`; `mcp:read`; scope resource `server` | medium/read; sem confirmação | `discover_configuration` → Registry + provider scoped de snapshot | CI Linux #13: vertical PluginManager/broker + 26/26 unitários; inclui redaction, negação, revogação em voo, sink fail-closed e ação sem approval. | Commit remoto limpo. Continua sem integração a provider operacional/de configuração real. Sem CRUD/associação. |
| Ticker `ticket.list`, `ticket.get`, `ticket.history`, `ticket.thread` | 1.4.9 candidate | `ticker:view`; account-scoped; `mcp:read` | read/sem confirmação | handlers Ticker resolvem número dentro da conta Core; thread exclui notas internas | Pin `0b603ad`; CI Linux #16: Ticker 140/140. | Source publicado; não ativo no DEV. |
| Ticker `ticket.create`, `ticket.reply` | 1.4.9 candidate | `ticker:create` / `ticket:reply`; `mcp:write` | write/confirmation Core | handlers exigem o contexto lease-bound e chamam `require_current()` antes do efeito; receipt idempotente no repositório Ticker | CI Linux #16: 140/140; cobertura Core/MCP de create/reply e replay. | Source publicado; não ativo no DEV. |
| Ticker `ticket.update`, `ticket.assign_to_self`, `ticket.unassign` | declarations presentes, fora do catálogo candidate | `ticker:manage`; `mcp:admin` | write/confirmation | handlers não elegíveis neste recorte account-scoped | Não contam entre as seis ações elegíveis nem foram testadas no novo vertical. | Não disponibilizar sem serviço/grant Registry e aprovação host exatos. |
| Maily `domains.list`, `mailboxes.list`, `domain.diagnostics` | 1.8.3 candidate | permissões de leitura do plugin; `mcp:read` | read/sem confirmação | handlers Core-context; `mailboxes.list` devolve `mailbox_ref` opaco | Pin `0950e70`; CI Linux #16: 157/157 e vertical de inventário. | Source publicado na branch; não ativo no DEV. |
| Maily `mailbox.quota`, suspend/reactivate, alias create/delete, mailbox.delete | 1.8.3 candidate | `email:manage`; scope por operação (`mcp:write`/`mcp:delete`) | write/confirmation Core obrigatória | handlers usam contexto Core lease-bound + journal idempotente | CI Linux #16: 157/157; vertical de quota com confirmação Core, provider sintético, journal e audit. | Source publicado em `0950e70`; policies desligadas. |
| Accounting `receivables.list`, `receivables.aging`, `billing.summary` | `0.1.14`, commit `d8400c49` | `accounting:read`; `mcp:read` | read/sem confirmação | handlers ledger usam `principal.identity` + serviço resolvido pelo Core sob lease | Owner CI Linux `47642638625` e M4 Linux CI #20: HTTP vertical descobre as três e executa `receivables.list`; CI também cobre context/broker. | Source publicado. Integração desta branch passou no Core pinado. Sem ativação. |
| Accounting `receivables.create`, `receivables.reverse` | `0.1.14`, commit `d8400c49` | `accounting:manage`; `mcp:write` | high/critical / W / confirmação | `_assistant_create_receivable`, `_assistant_reverse_receivable` | Owner CI Linux `47642638625`: create percorre confirmação de sessão+CSRF e execução MCP. | Create e replay sintético comprovados; `reverse` fica fora de proposta executável até vertical individual e receipt recovery. Três ações `payments.*` foram retiradas do manifest por falta de receipt Core. |

## Inventário completo das 52 declarações

Os handlers registados e schemas vêm dos manifests pinados pelo workflow. `R` significa leitura sem confirmação; `W` significa escrita que exige confirmação Core no candidate. `mcp:*` é o scope OAuth derivado do tipo de operação. A coluna de prova separa teste de pacote/handler de vertical MCP/Core: uma suite de plugin não demonstra por si só percurso OAuth/PluginManager/execução. Onde o CI só executou vertical de algumas ações, a limitação fica indicada na secção de contagem.

| Action ID | Versão | Capability | OAuth | Risco / efeito / confirmação | Handler registado | Evidência neste snapshot |
|---|---:|---|---|---|---|---|
| `servers-manager.hosting.associate_account` | 1.0.0 | `servers-manager:inventory.associate` | `mcp:read` + `mcp:admin` | critical / W / privileged | handler edge → `resource_account_edge_command.apply()` | Vertical Hosting CI #18; teste de composição usa probe. |
| `servers-manager.site.associate_account` | 1.0.0 | `servers-manager:inventory.associate` | `mcp:read` + `mcp:admin` | critical / W / privileged | handler edge → `resource_account_edge_command.apply()` | Vertical Site CI #18; teste de composição usa probe. |
| `sql-manager.database.inventory` | 1.0.0 | `sql-manager:view` | `mcp:read` | low / R / não | handler inventory Registry-only | Suite SQL CI #18; sem provider SQL write. |
| `sql-manager.database.associate` | 1.0.0 | `sql-manager:manage` | `mcp:read` + `mcp:admin` | critical / W / privileged | handler database edge → capability Core no-arg | Vertical Database CI #18. |
| `sql-manager.database.list` | 1.0.0 | `sql-manager:view` | `mcp:read` | low / R / não | handler database list | Suite SQL CI #18. |
| `sql-manager.database.create` | 1.0.0 | `sql-manager:manage` | `mcp:read` + `mcp:write` | high / W / sim | handler database create | Suite SQL CI #18; executar depende de tuple/grant host-owned. |
| `sql-manager.database.detail` | 1.0.0 | `sql-manager:view` | `mcp:read` | low / R / não | handler database detail | Suite SQL CI #18. |
| `sql-manager.user.list` | 1.0.0 | `sql-manager:view` | `mcp:read` | low / R / não | handler user list | Suite SQL CI #18. |
| `sql-manager.database.privileges.list` | 1.0.0 | `sql-manager:view` | `mcp:read` | low / R / não | handler privilege list | Suite SQL CI #18. |
| `sql-manager.database.privileges.set` | 1.0.0 | `sql-manager:sql-write` | `mcp:read` + `mcp:write` | high / W / sim | handler privilege set | Suite SQL CI #18; não ativada. |
| `sql-manager.database.privileges.revoke` | 1.0.0 | `sql-manager:sql-write` | `mcp:read` + `mcp:write` | high / W / sim | handler privilege revoke | Suite SQL CI #18; não ativada. |
| `sql-manager.database.delete` | 1.0.0 | `sql-manager:delete` | `mcp:read` + `mcp:delete` | critical / W / sim | handler database delete | Suite SQL CI #18; não ativada. |
| `sql-manager.user.delete` | 1.0.0 | `sql-manager:delete` | `mcp:read` + `mcp:delete` | critical / W / sim | handler user delete | Suite SQL CI #18; não ativada. |
| `domain-watcher.domains.list` | 1.0.0 | `domain-watcher:view` | `mcp:read` | low / R / não | handler bounded domain inventory | Suite Domain CI #18. |
| `domain-watcher.domain.get` | 1.0.0 | `domain-watcher:view` | `mcp:read` | low / R / não | handler bounded domain detail | Suite Domain CI #18. |
| `domain-watcher.domain.associate_account` | 1.0.0 | `domain-watcher:admin` | `mcp:read` + `mcp:admin` | critical / W / privileged | handler edge → capability Core no-arg | Vertical Domain CI #18. |
| `domain-watcher.monitors.list` | 1.0.0 | `domain-watcher:view` | `mcp:read` | low / R / não | handler monitor inventory | Suite Domain CI #18. |
| `domain-watcher.monitor.create` | 1.0.0 | `domain-watcher:manage` | `mcp:read` + `mcp:write` | medium / W / sim | handler monitor create | Suite Domain CI #18; provider required. |
| `ticker.ticket.list` | 1.0.0 | `ticker:view` | `mcp:read` | low / R / não | handler ticket list | Ticker suite CI #18; read vertical. |
| `ticker.ticket.get` | 1.1.0 | `ticker:view` | `mcp:read` | low / R / não | handler ticket get | Ticker suite CI #18. |
| `ticker.ticket.history` | 1.1.0 | `ticker:view` | `mcp:read` | low / R / não | handler ticket history | Ticker suite CI #18. |
| `ticker.ticket.thread` | 1.1.0 | `ticker:view` | `mcp:read` | medium / R / não | handler ticket thread (sem notas internas) | Ticker suite CI #18. |
| `ticker.ticket.create` | 1.0.0 | `ticker:create` | `mcp:read` + `mcp:write` | medium / W / sim | handler ticket create | Ticker Core/MCP suite CI #18. |
| `ticker.ticket.reply` | 1.1.0 | `ticker:reply` | `mcp:read` + `mcp:write` | medium / W / sim | handler ticket reply | Ticker Core/MCP suite CI #18. |
| `ticker.ticket.update` | 1.0.0 | `ticker:manage` | `mcp:read` + `mcp:admin` | medium / W / sim | handler ticket update | Declarada; fora do vertical compatível desta composição. |
| `ticker.ticket.assign_to_self` | 1.0.0 | `ticker:manage` | `mcp:read` + `mcp:admin` | low / W / sim | handler assign-to-self | Declarada; fora do vertical compatível desta composição. |
| `ticker.ticket.unassign` | 1.0.0 | `ticker:manage` | `mcp:read` + `mcp:admin` | low / W / sim | handler unassign | Declarada; fora do vertical compatível desta composição. |
| `maily.domains.list` | 1.0.0 | `email:view` | `mcp:read` | low / R / não | handler domain inventory | Maily Core/MCP suite CI #18. |
| `maily.mailboxes.list` | 1.0.0 | `email:view` | `mcp:read` | low / R / não | handler mailbox inventory | Maily suite CI #18. |
| `maily.domain.diagnostics` | 1.0.0 | `email:view` | `mcp:read` | low / R / não | handler domain diagnostics | Maily suite CI #18. |
| `maily.mailbox.quota` | 1.0.0 | `email:manage` | `mcp:read` + `mcp:write` | high / W / sim | handler quota | Maily Core/MCP vertical CI #18. |
| `maily.mailbox.suspend` | 1.0.0 | `email:manage` | `mcp:read` + `mcp:write` | high / W / sim | handler suspend | Maily suite CI #18; não ativada. |
| `maily.mailbox.reactivate` | 1.0.0 | `email:manage` | `mcp:read` + `mcp:write` | high / W / sim | handler reactivate | Maily suite CI #18; não ativada. |
| `maily.mailbox.alias.create` | 1.0.0 | `email:manage` | `mcp:read` + `mcp:write` | high / W / sim | handler alias create | Maily suite CI #18; não ativada. |
| `maily.mailbox.alias.delete` | 1.0.0 | `email:manage` | `mcp:read` + `mcp:delete` | high / W / sim | handler alias delete | Maily suite CI #18; não ativada. |
| `maily.mailbox.delete` | 1.0.0 | `email:manage` | `mcp:read` + `mcp:delete` | critical / W / sim | handler mailbox delete | Maily suite CI #18; não ativada. |
| `ssl-manager.inventory.by_domain` | 1.0.0 | `ssl-manager:view` | `mcp:read` | low / R / não | `assistant_inventory` | SSL suite CI #18; provider inventory opcional. |
| `ssl-manager.certificate.validity` | 1.0.0 | `ssl-manager:view` | `mcp:read` | low / R / não | `assistant_validity` | SSL suite CI #18; provider inventory opcional. |
| `ssl-manager.domain.preflight` | 1.0.0 | `ssl-manager:diagnose` | `mcp:read` | low / R / não | `assistant_preflight` | SSL suite CI #18; sem issuance provider. |
| `backup-manager.sites.list` | 1.0.0 | `backup:view` | `mcp:read` | low / R / não | handler site inventory | Backuper suite CI #18. |
| `backup-manager.archives.list` | 1.0.0 | `backup:view` | `mcp:read` | low / R / não | handler archive inventory | Backuper suite CI #18. |
| `backup-manager.archives.create` | 1.0.0 | `backup:create` | `mcp:read` + `mcp:write` | medium / W / sim | `_action_create_site` → `_create_single_archive`; receipt resolver | Backuper CI #18 (crash-after-effect/recovery + Core vertical). |
| `sftp-manager.hosting.inventory` | 1.0.0 | `sftp-manager:view` | `mcp:read` | low / R / não | handler hosting inventory | Owner Linux CI `47640775966` e M4 Linux CI #20: OAuth HTTP→Core→PluginManager; A permitido e B negado antes da consulta ao repositório. |
| `sftp-manager.hosting.create` | 1.0.0 | `sftp-manager:create` | `mcp:read` + `mcp:write` | medium / W / sim | handler hosting create | Declarada; Core v1 não fornece ainda permission/quota port integrado. |
| `sftp-manager.access.replace_key` | 1.0.0 | `sftp-manager:replace-key` | `mcp:read` + `mcp:write` | high / W / sim | handler replace key | Declarada; sem vertical OAuth/PluginManager nem backend OpenSSH. |
| `sftp-manager.access.revoke` | 1.0.0 | `sftp-manager:revoke` | `mcp:read` + `mcp:write` | high / W / sim | handler revoke access | Declarada; sem vertical OAuth/PluginManager nem backend OpenSSH. |
| `vhost-manager.discover_configuration` | 1.0.0 | `vhost-manager:discover` | `mcp:read` | medium / R / não | `discover_configuration` → Registry/provider scoped snapshot | VHost vertical + 26 unitários CI #18; config provider real ausente. |
| `accounting-manager.receivables.list` | 1.0.0 | `accounting:read` | `mcp:read` | low / R / não | `_assistant_list_receivables` | Owner Linux CI `47642638625`: descoberto e chamado via HTTP OAuth/MCP/Core/PluginManager. |
| `accounting-manager.receivables.aging` | 1.0.0 | `accounting:read` | `mcp:read` | low / R / não | `_assistant_receivables_aging` | Owner Linux CI `47642638625`: descoberta autorizada/schema; não chamada no HTTP vertical. |
| `accounting-manager.billing.summary` | 1.0.0 | `accounting:read` | `mcp:read` | low / R / não | `_assistant_billing_summary` | Owner Linux CI `47642638625`: descoberta autorizada/schema; não chamada no HTTP vertical. |
| `accounting-manager.receivables.create` | 1.0.0 | `accounting:manage` | `mcp:read` + `mcp:write` | high / W / sim | `_assistant_create_receivable` | Owner Linux CI `47642638625`: confirmação por Core sessão+CSRF, execução MCP e replay. |
| `accounting-manager.receivables.reverse` | 1.0.0 | `accounting:manage` | `mcp:read` + `mcp:write` | critical / W / sim | `_assistant_reverse_receivable` | Candidate declarada; sem vertical HTTP nem prova de receipt recovery. |

As versões acima são as versões das actions no manifest (não as versões dos plugins). Os scopes são requisitos do protocolo, não autorização suficiente: Core revalida capability/grant, principal, serviço, conta e recurso em cada invocation. Operações destrutivas ou críticas permanecem fora de execução real nesta branch.

## Agrupamento para revisão de allowlist

| Grupo | Quantidade neste candidato | Tratamento proposto |
|---|---:|---|
| Leitura normal | 7 ferramentas Core estáticas + 25 actions de plugin read-only | Allowlist exacta por ID/versão quando necessária; descoberta mantém conta, serviço e permission scope. |
| Leitura administrativa | 2 ferramentas Core (`search_accounts`, `account_entitlements`) | `mcp:read` + `mcp:admin`, Superadmin e autorização administrativa live; sem IDs de conta nos resultados de pesquisa. |
| Escrita com confirmação | 19 actions de plugin com risco low/medium/high e efeito write | Aprovação host-owned exacta por ID/versão, capability, scope/serviço e classe de confirmação; sem wildcard. Não há grant transitivo. |
| Crítica privilegiada | 4 associações (Servers hosting/site, SQL database, Domain domain) + 4 outras actions critical | As quatro associações têm tuple de relação e classe `privileged` aprovados como contrato, mas policy real continua desligada. As outras quatro critical exigem revisão host-owned própria e permanecem não executáveis; confirmação do manifest sozinha não basta. |

As quantidades classificam declarações, não disponibilidade no host. Os 52 Action IDs são enumerados individualmente acima; o snapshot DEV continua com zero actions dinâmicas.

## Capacidades Core pedidas e lacunas

| Capacidade | Estado neste candidato |
|---|---|
| Pesquisa de contas/clientes | Implementada como `search_accounts`, apenas para Superadmin com `mcp:admin`, sobre contas já consentidas; nomes sem IDs. Criação de clientes permanece não exposta até integrar o fluxo Core existente pelo broker. |
| Packages e entitlements | `account_entitlements` implementada para Superadmin na conta selecionada, com `mcp:admin` e revalidação live de `admin:accounts:view`. Devolve package/version, capabilities, features e limites numéricos de serviço normalizados; não devolve IDs. |
| Serviços | `available_services` lista serviços ativos já autorizados no contexto selecionado. |
| Permissões efetivas | `effective_permissions` revalida permissões no Core. |
| Recursos | Descoberta existente mais pesquisa/paginação e resolução segura por Registry; sem enumeração cross-account. |
| Associação de recursos | Quatro ações tipadas existem como candidates de source/policy. Nenhuma está disponível no catálogo live; confirmação Core e grants em ambas as contas continuam obrigatórios. |
| Referências ambíguas | Resolução exata e única; duplicados retornam estado ambíguo, parcial retorna sugestões autorizadas para o mesmo contexto. |
| Criação de clientes/serviços | `AdministrationStore.create_customer_operation` já existe para o fluxo autenticado do Core, com chave idempotente e criação atómica de conta/manager/package/serviços; ainda não há adapter MCP que reutilize o mesmo authorization/confirmation/ledger sem abrir um segundo sistema. Mantém-se não exposta até integrar esse caminho pelo broker Core existente. |

## Contagem operacional

- **Ações declaradas nos dez manifests pinned:** 52 (Servers 2, SQL 11, Domain 5, Ticker 9, Maily 9, SSL 3, Backuper 3, SFTP 4, VHost 1, Accounting 5). Esta contagem inclui ações que ficam fora do catálogo por falta de approval, provider ou grant.
- **Composição conjunta de `PluginManager`:** CI Linux #20 passou no SHA `6e12c65` com dez plugins/52 ações, incluindo Accounting 0.1.14 e SFTP 0.3.6. A composição registou 52 handlers de probe e os descobriu no catálogo sintético; handlers de negócio efetivos nessa instância: **0**. Não contar esses probes como execução.
- **Actions com handler real exercitado em verticais pinned:** os testes existentes são por plugin e não representam uma única sessão MCP composta. A CI separa o probe de composição dos verticais reais e não soma registos de probe a execuções de negócio. Continua pendente uma matriz automática por Action ID que some os casos verticais sem inferir cobertura a partir da contagem de testes.
- **Handlers de negócio registados na composição conjunta:** 0; a instância conjunta testa colisões e desativação com probes inertes. Os handlers reais são exercitados em verticais isolados por plugin.
- **Executáveis no host/DEV:** 0 actions dinâmicas; as allowlists/policies reais continuam desligadas. Os testes usam fixtures host-owned e contas sintéticas.
- **MCP candidate nesta branch:** 9 ferramentas estáticas (7 de leitura disponíveis a `mcp:read`; `search_accounts` e `account_entitlements` exigem também `mcp:admin`).
- **Ambiente publicado observado antes desta tranche:** runtime anterior read-only de cinco ferramentas; esta branch não foi instalada.
- **MCP live observado no DEV:** 5 ferramentas read-only da versão anterior; esta branch não está instalada.
- **Ações dinâmicas efetivamente disponíveis em DEV:** 0. O catálogo/allowlist e as quatro policies de associação continuam desligados.
- **Actions com vertical HTTP OAuth/Core/PluginManager no workflow M4 Linux #20:** 11 IDs — `servers-manager.hosting.associate_account`, `servers-manager.site.associate_account`, `sql-manager.database.associate`, `domain-watcher.domain.associate_account`, `ticker.ticket.create`, `ticker.ticket.reply`, `maily.domains.list`, `maily.mailbox.quota`, `accounting-manager.receivables.list`, `accounting-manager.receivables.create` e `sftp-manager.hosting.inventory`.
- **Writes com recuperação crash-after-effect e receipt sem segunda execução demonstradas:** 5 IDs — Servers hosting/site, SQL database association, Domain domain association e Backuper `archives.create`. Accounting create tem replay/idempotência normal, sem crash-after-effect provado.
- **Actions bloqueadas por dependência operacional externa identificada:** 7 — SSL 3 (inventory provider/certificate inventory/DNS provider), VHost `discover_configuration` (provider operacional de configuração) e SFTP 3 writes (Core permission/quota port compatível + agente OpenSSH ausentes). Além destas, todas as actions continuam indisponíveis em host/DEV porque catálogo e policies reais estão desligados.
- **Candidatas de associação com owner/action identificados:** 4 (hosting, site, database via SQL Manager, domain). Isso não equivale a ferramentas executáveis no host.
- **Outros plugins nesta matriz:** candidatos não contam como disponíveis até source limpo, handler real, CI Linux e tuple/policy aprovados.

CI Linux #18 e Host Lifecycle #37 passaram no SHA `c3a1ed9`, com Accounting 0.1.13/55 actions. A CI M4 #20 e Host Lifecycle #39 passaram no SHA `6e12c65`; a primeira teve 794 testes e 21 subtests aprovados, e a segunda 286 testes aprovados. A expansão executou Accounting 0.1.14 (`d8400c49`) e SFTP 0.3.6 (`8c4ba468`) em verticais HTTP; Host Lifecycle passou as suites Linux de runtime/Core. O probe de composição confirma 52 declarações, 52 registos e 52 descobertas sintéticas; os 52 são stubs sem lógica de negócio, portanto zero handlers reais na instância conjunta. Os 11 Action IDs de HTTP listados acima foram testados em verticais por plugin nesta CI integrada. As três escritas SFTP permanecem sem contexto/API permission-quota v1 e sem agente OpenSSH. Backuper cobre fault injection pós-efeito e receipt recovery sem segundo arquivo/dispatch. Nenhum teste consultou recursos reais. `archive_hash_attested=false`; este branch não instala MCP 0.3.0 nem altera CT100/CT47000.

## Preparação M4 / release

- **Versão prevista:** MCP `0.4.0` é o alvo provisório M4; ainda não foi criado nem construído um artefacto 0.4.0. O M3 original `0.3.0` permanece independente, bundle SHA-256 `a51f01d4e52c1770ab9bd108569287187a021446c666851af1a77887f406fc85`; `archive_hash_attested=false` mantém-se.
- **Manifesto de source:** os dez refs/versões exatos estão pinados no workflow desta branch e no probe de composição. Isto é proveniência de source, não prova de wheel reproduzível. Não existem ainda hashes de wheels M4 para os dez pins nem manifesto de bundle consolidado; não publicar M4 com wheels antigas de outras versões.
- **Allowlist/policies:** as propostas são por Action ID + versão, capability, serviço e scope; grupos e níveis estão discriminados acima. Não há wildcard. Catálogo/allowlists/policies reais continuam desligados, logo nenhuma das 52 ações é executável em DEV.
- **Rollback seletivo:** conservar cada wheel anterior por plugin e o lock M3 0.3.0; promover apenas um subset com hashes/proveniência e policy tuple correspondente. Em falha, reverter a wheel e remover a entrada exata de catálogo/policy desse Action ID; não tocar no bundle M3 nem fazer merge para branches operacionais.
- **Gate antes de release:** construir duas vezes em Linux a partir dos refs pinados, comparar hashes/payload/RECORD e fixar o manifest de hashes no catálogo host-owned; executar as duas famílias de CI sobre o snapshot final. A CI atual é de testes dos sources, não build/release de wheels.

## Fronteira Host Lifecycle e integração

Esta branch de integração separada combina localmente `codex/mcp-operational-expansion-01` @ `5b0f784` com a branch Atlas `codex/host-bootstrap-lifecycle-02` @ `774fe38`. A sobreposição semântica em `tests/test_assistant_action_policy_config.py` e `tests/test_standalone_composition.py` foi reconciliada preservando as guards host-owned e o helper privado que escreve `plugins.json` com mode 0600. A integração mantém a autorização e identidade no Core; o Gateway mTLS encaminha DTOs fixos; Host Lifecycle usa catálogo aprovado, lock global, ledger, idempotência e audit outbox; MCP é um adapter finito. As duas workflows estão configuradas para correr na branch de integração e o probe conjunto valida os dez manifests. Os verticais reais continuam individualmente pinados e o probe de `PluginManager` usa handlers inertes, pelo que não afirma um percurso único OAuth→negócio com todos os plugins. M3 permanece artefacto separável; nenhum CT100/CT47000, DEV, policy real ou recurso de cliente foi alterado.
