# Pedido ao responsável pelo Atlas — Accounting Manager no Mission Control DEV

**Decisão pedida:** rever e aprovar as capacidades host-owned abaixo e indicar owners, contratos existentes, branch/base de integração e critérios de aceitação. O objetivo é integrar o Accounting Manager como plugin independente no Mission Control DEV. Este pedido não autoriza instalação, ativação, deploy, escrita em produção, cobranças, pagamentos ou emissão fiscal.

## O que já confirmámos no Atlas

Não é necessário criar um mecanismo paralelo para:

- **Plugin API/lifecycle em processo:** Core API 1.1.0, `PluginManifest`, `PluginSource`, loader validado, `PluginContext.add_permission`, `add_blueprint`, `add_menu_item` e callbacks `register/initialize/shutdown`. Exemplo concreto: SQL-Eler, `plugins/sql_eler/manifest.json`, `core_adapter.py` e `plugin.py`.
- **Manifesto declarativo:** `core/plugin_registry.py` valida permissões, menus PT/EN, serviços, `service_entitlements`, configurações, event types e subscriptions. O plugin declara a capacidade; não cria grants.
- **Autorização e isolamento de recursos:** `CoreServices.authorization`, `AuthorizationRequest`, contexto cliente/delegação e porta `CoreServices.resource_context` → `ResourceContext`. O guard central aplica autorização e CSRF a rotas registadas pelo Plugin Manager. Tipos de recursos sem resolver host-owned falham fechados.
- **Permissões por serviço:** `PluginManifest.service_entitlements` e `PluginRegistry.service_entitlements` projetam declarações apenas quando a origem está enabled. O Core valida associação de serviço, membership/grant individual e ownership. O adaptador `ServiceEntitlementResolver` existente está documentado em `docs/core/CORE2-PHASE3-PERMISSIONS.md`.
- **Auditoria e eventos:** `CoreServices.audit`/`AuditSink` e `CoreServices.plugin_ports` podem fornecer publisher; `core/events.py` implementa publisher scoped, outbox durável, subscriptions aprovadas pelo host e idempotência. `core/app.py` faz a composição explícita do publisher.
- **Settings por plugin:** `CorePluginSettingsPort` e `CoreSettingsStore` têm schemas declarativos, versões, validação, revisão concorrente e audit. A composition root tem de aprovar/injetar o schema.
- **Instalação/atualização/desativação:** o contrato de lifecycle G62 já define catálogo de artefactos aprovados, hashes de wheels, dependências exatas, operação tipada, journal, worker e composição nova. Está documentado como laboratório/contrato, não como instalador operacional. Não há hot-unload; disable exige composição/arranque novo. Remove lógico não significa apagar dados.
- **Integração visual:** menu namespaced do manifest/plugin, labels PT/EN e templates/estáticos da distribuição. A shell Mission Control aplica tema, navegação e contexto; plugin não cria outra navbar/sidebar. O plugin demonstra esta forma em SQL-Eler.

Referências para confirmar na branch Atlas selecionada pelo responsável: `docs/core/PLUGIN_CONTRACT_V1.md`, `PLUGIN_SDK_V1.md`, `PLUGIN_LIFECYCLE_V1.md`, `CORE2-PHASE3-PERMISSIONS.md`, `core/contracts.py`, `core/plugin_registry.py`, `core/events.py`, `core/configuration.py` e distribuição SQL-Eler.

## Contratos/capacidades concretos a confirmar ou completar

1. **Service Entitlements consultáveis no runtime do plugin.** Confirmar qual port `plugin_ports` fornece o adapter autorizado derivado do `AdministrationStore`/`PluginRegistry`, a sua assinatura, revisão por pedido e comportamento ausente. Precisa responder se o `tenant_account_id` tem `accounting_manager` (livros próprios) ou `platform_billing` (portal de faturação 47Flare) ativo. A decisão de pessoa continua em `AuthorizationService`; não expor query direta às tabelas Core nem aceitar IDs de conta como prova de acesso.
2. **Storage e migrações owned pelo plugin.** Confirmar convenção host para diretório privado e persistente por distribuição/tenant, permissões, backup/restore, exportação, upgrade e retenção após disable/remove. Confirmar se existe runner/manifesto de migrations aprovado ou se o plugin é responsável por migrations versionadas próprias, aplicadas explicitamente antes da nova composição, transacionalmente e sem executar em `register/initialize`. As tabelas de domínio nunca devem ser colocadas no SQLite Core/clients.
3. **Manifesto e catálogo de distribuição.** Confirmar schema exato aceite pela composição/alocação de `PluginManifest` e `PluginDistributionSpec`, onde residem nome/version/API range, permissions, services, menus, settings schema, event types/subscriptions e hashes aprovados. Indicar processo/owner que aprova a wheel/artifact e catálogo fechado; não habilitar discovery de packages instalados.
4. **Lifecycle end-to-end no DEV.** Indicar caminho atualmente suportado para build determinístico, análise, hash, inclusão no wheelhouse, aprovação host-owned, install/update/rollback, composição nova e disable. Confirmar owner de worker/admin UI e estados operacionais; G62 isoladamente não prova executor/instalador operacional. Definir retenção de dados após remove e proibir deleção implícita. Até confirmação, desenvolver/testar como source tree sintética, sem alegar plugin instalável.
5. **Registo e lifecycle de permissões.** O artefacto 0.1.0 declara apenas `accounting:read`, `accounting:manage`, `accounting:payments_manage` e `accounting:reports_read`, que são as capacidades efetivamente usadas pelas rotas. Confirmar que o host só publica grants associados à instalação aprovada, suporta grants individuais/account context, revoga no disable/remove conforme política e nunca converte service entitlement em permissão pessoal. Confirmar convenção de scope/resource para operações da plataforma e `tenant_books`. Permissões para emissão documental, faturação integrada e integrações foram excluídas desta versão.
6. **Integração visual.** Confirmar schema de `navigation`/`menus` no manifest ativo, endpoint namespaced, url prefix permitido, template/static roots, nomes de blueprint, rotas context-aware e procedimento para entrar na composição visual DEV sem alterar o shell. Confirmar APIs do design system e locale/theme context que plugins podem reutilizar.
7. **Audit e eventos.** Confirmar que a composição DEV injeta `AuditSink` não laboratorial e como obter um publisher scoped para event types `accounting.*`, subscriptions autorizadas e identidade pseudonimizada. Documentar limites de payload, retenção, outbox retry e idempotency. Sem estas portas, a aplicação mantém audit/outbox local sintético e não anuncia notificações inter-plugin.
8. **Recurso Registry.** Confirmar os tipos resolvidos no runtime DEV (servidor, VM, container, domínio, serviço) e a port host-owned efetiva. Requerer costeamento por referências opacas sem acesso a DB de Servers/Domain/Ticker/etc. Para recurso partilhado, a base real é um custo único e as alocações levam regra/versionamento próprios.

## Entregáveis pedidos ao responsável pelo Atlas

- Matriz “existe e pronto / existe apenas lab / falta” para os oito pontos, com nomes de módulos/ports e branch/commit de referência atual.
- Decisão sobre nomenclatura e ownership dos services `platform_billing` e `accounting_manager`, respetivos `service_entitlements` e forma da associação à conta.
- Especificação curta da API de storage/migrations, diretórios e sobrevivência após desinstalação.
- Confirmação do fluxo e owner para aprovar/build/instalar artefacto no Mission Control DEV, separado do runtime publicado atual.
- Aceitação do manifest 0.1.0, das quatro permissões em uso, do service `accounting_manager` e navegação PT/EN; apontar validações que exigem alteração Core, sem as implementar unilateralmente. A declaração de service entitlement no manifest não substitui consulta ao entitlement ativo em runtime.
- Aceitação dos event types `accounting.invoice.created`, `.due`, `.overdue`, `accounting.payment.received`, `.failed`, `accounting.subscription.renewal_due`, `accounting.expense.recorded`, ou fornecer convenção aprovada.
- Contrato de Resource Registry para consultar owner/status/contexto e mecanismo para disponibilizar métricas de custo aprovadas.
- Indicação de fixtures/fábrica de composição que devem ser usadas para testar ausência, disabled, entitlement revogado, account transfer, CSRF, permissão negada, falha de migration e atualização.

## Invariantes e fora do pedido

- Core continua autoridade de conta, identidade, membership/delegação, permissão, package/entitlement e recursos.
- Sem dependência obrigatória do Core em Accounting Manager e sem imports/SQL diretos a outros plugins.
- Não alterar contratos Core neste ramo. Qualquer alteração necessária deve ser proposta e aprovada pelo owner do Atlas num ramo próprio.
- Não usar base de produção, serviços partilhados, pagamentos/gateways reais, emissão fiscal, AT, SAF-T real, nem expor custos/margens de plataforma ao cliente.
- Instalação/ativação só após o fluxo DEV ser confirmado e numa ação separada explicitamente autorizada.
