# Accounting Manager 0.1.7 — revisão host-owned

Este candidato não está instalado nem ativo no DEV. A revisão 0.1.5 detetou limitações no dispatcher Core; por isso, 0.1.7 não declara nem publica eventos de notificação. Nenhuma operação envia email, cria notificação in-app ou contacta clientes.

## Composição e autorização mantidas

Service keys independentes: `accounting-manager.tenant-books` e `accounting-manager.platform-billing`.

Resource type: `financial-ledger` v1.0.0, metadata `ledger_scope`. A composição confiável tem de aprovar `resource_read_types=("financial-ledger",)` explicitamente; não derivar esta permissão do manifesto nem de `core_adapter.py`.

Portas usadas: `core.plugin_storage`, `core.account_context`, `core.platform_context`, `core.service_entitlements`, `core.resource_authorization`, `core.events`, `context.services.audit`, `context.resources.resolve_service_id`, `context.resources.discover`, guardas host-owned de autorização e CSRF.

Policies de Resource Authorization continuam separadas por cada service key, resource type `financial-ledger` e operações derivadas das permissões: `accounting:read` → `accounting.read`; `accounting:manage` → `accounting.manage`; `accounting:payments_manage` → `accounting.payments_manage`; `accounting:payment_report` → `accounting.payment_report`; `accounting:reports_read` → `accounting.reports_read`. Não aprovar wildcard, fallback ou grant reutilizável entre serviços. Cada operação revalida conta, identidade/sessão, service, entitlement, permissão e recurso.

Provisioning Registry continua exclusivo do POST explícito Superadmin `/dashboard/accounting/provision`; GET não regista recursos. A descoberta Core só devolve recursos ativos e não prova ausência de uma incarnation revogada histórica; reconciliação de revogação continua host-owned.

Migrations 1–9 correm sequencialmente no `core.plugin_storage`. O audit Core usa apenas `financial_operation` e metadata allowlisted (operação, service key, ledger scope); a auditoria contabilística detalhada permanece na transação local. O worker mantém o task existente `deliver-domain-events` (60 s, timeout 30 s) pela composição normal do `plugin_worker` para a outbox de domínio; a aprovação é parte do artefacto/composição ativa, não uma allowlist independente de task.

## Eventos de domínio

O manifesto declara somente:

- `accounting-manager.revenue.recorded` — `accounting:manage`.
- `accounting-manager.expense.recorded` — `accounting:manage`.
- `accounting-manager.payment.received` — `accounting:payments_manage`.

O worker publica pela API Core com account/service associados à outbox local e revalida o service. Falha de associação deixa a linha local pendente para retry; o estado do scheduler pode terminar como success porque as exceções são capturadas por item. Os testes host-owned devem inspecionar contadores/estado da outbox além do estado do scheduler. Não se alega atomicidade entre stores nem exactly-once.

## Lembretes em 0.1.7

As políticas e os avisos continuam no storage privado do Accounting Manager, estritamente isolados por conta e âmbito financeiro. O task pode materializar rascunhos locais com idempotência e cancelar rascunhos locais após liquidação ou expiração. O formulário manual guarda uma pré-visualização local; interface, estado, auditoria e histórico dizem explicitamente que não foi enviada. O fluxo de rascunhos nunca chama `publish` ou `publish_from_worker`; o worker usa `publish_from_worker` exclusivamente para os três eventos de domínio. O manifesto não declara os quatro IDs de notificação da 0.1.5.

**Não aprovar nem ativar notificações** até os seguintes contratos host-owned estarem resolvidos e revistos:

1. `AdministrationStore.notification_recipients()` atualmente devolve todos os Superadmins ativos sem filtrar a permissão solicitada. Para `admin-alert`, definir e aplicar recipients permission-aware, ou aprovar formalmente o envio a todos os Superadmins como política separada.
2. O Notification Dispatcher v1 não revalida estado contabilístico de cobrança/vencimento após aceitar um evento. Definir hook de elegibilidade/supressão/cancelamento no momento da entrega, abrangendo liquidação, alteração de vencimento e revogação de serviço; ou documentar a semântica de entrega já aceite.
3. O host não tem allowlist independente por event/channel em `PluginDistributionSpec`; aprovar a próxima distribuição só depois de rever o manifesto completo, os recipients, as permissões e os canais `in_app,email`. Email mantém-se desativado nesta versão.

## Gates operacionais e capacidades em falta

- **Fila central de cobranças:** existe `core.account_directory.list_active()` com revalidação Superadmin e `admin:accounts:view`, mas não pagina/limita e a leitura de auditoria é best-effort. O plugin não usa esta porta para compor uma fila de cobranças e não trata a listagem de contas como autorização financeira. Aprovação de uma fila central fica bloqueada até haver listagem limitada/paginada e auditoria fail-closed. Cada conta continua a exigir account context, service/entitlement e Resource Authorization por recurso/operação.
- **Catálogo de serviços/planos:** não foi identificado contrato Core genérico para listar catálogo/associações da conta. `own_services` e `discover_services` não são equivalentes. O plugin mantém referência textual e não cria catálogo paralelo.
- **Documentos/anexos:** não foi identificado port Core genérico scoped para conta/ledger; `core.plugin_storage` e Filer não são substitutos. O campo atual guarda só referência externa textual.
- **Auditoria do diretório:** enquanto `list_active()` engolir falha de auditoria, não alegar uma visão central auditada apoiada por esse método.

## Rota estática do plugin

A folha Accounting é servida exclusivamente em `/dashboard/accounting/assets/<filename>` pelo endpoint estático do blueprint, protegido por `accounting:read`. O HTML deve referenciar essa URL; `/dashboard/static/` é reservado ao handler estático Core e não deve ser usado pelo plugin.

## Validação pedida

1. Validar o manifesto 0.1.7 com o parser oficial; confirmar ausência de `notification_events` e que os únicos events são os três eventos de domínio acima.
2. Confirmar composição de `PluginDistributionSpec` com portas, serviços, policies, resource read scope, task e runtime compatíveis, sem ativar notificações.
3. Exercitar a task no lifecycle normal do `plugin_worker`, incluindo restart, disable, claim exclusivo, timeout, serviço revogado, retry local e idempotência; observar outbox e scheduler.
4. Confirmar que `core.account_directory` não foi incluído como capability do plugin nesta versão e manter a fila global, catálogo dinâmico, documentos e entrega de notificações atrás dos gates indicados.

Este documento pede revisão. Não aprova políticas, serviços, scopes, task ou distribuição por si próprio.
