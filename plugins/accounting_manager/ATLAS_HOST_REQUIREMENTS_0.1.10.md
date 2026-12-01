# Accounting Manager 0.1.10 — pedido de aprovação host-owned

## Estado e validação autorizada

Esta versão limita a entrega à notificação `billing.customer-notice`, apenas pelo canal `in_app`, para membros do cliente que o Core autorize. O email não é declarado nem solicitado; nenhum aviso é dirigido à audiência `active_superadmins`. A regra D-10 e todas as regras automáticas começam desativadas.

A UI conserva a sugestão D-3 para Superadmin como regra desativada e identificada como pendente de aprovação Atlas. O backend recusa ativar ou enfileirar avisos Superadmin. A migração 11 desativa regras antigas de Superadmin, regista a decisão na auditoria local e marca linhas de aviso administrativo ainda pendentes como falhadas com `host_notification_approval_pending`, preservando o histórico.

Os testes DEV devem usar exclusivamente contas A/B e utilizadores sintéticos. Aprovar apenas o aviso de cliente `in_app` para esse E2E; não inserir Superadmins reais como destinatários, não ativar eventos administrativos e manter o email global do Core desligado. O envio manual pelo administrador destina-se ao cliente Core autorizado; não existe botão de envio para Superadmins nesta versão.

## Aprovação exata solicitada

Solicita-se apenas esta política no `PluginDistributionSpec` confiável:

| Campo | Valor exato |
| --- | --- |
| Plugin | `accounting-manager` |
| Event ID | `accounting-manager.billing.customer-notice` |
| Service key | `accounting-manager.platform-billing` |
| Permission | `accounting:read` |
| Registry resource type | `financial-ledger` |
| Delivery guard | `accounting.notice.eligibility` |
| Audience | `none` — apenas membros autorizados da conta cliente |
| Channel | `in_app` |

O manifesto declara este único notification event e restringe os canais a `in_app`. Não aprovar `email`, `active_superadmins`, `accounting-manager.billing.admin-alert` nem `accounting-manager.books.admin-alert`. Esses alertas permanecem adiados até existir um sink integralmente sintético para validação e aprovação host-owned específica.

## Guard, fila e idempotência

O guard recebe referências opacas fornecidas pelo Core, encontra a notificação local no mesmo account/ledger e confirma que a referência canónica do Registry corresponde ao binding ativo e à cobrança. Recalcula o saldo em aberto e verifica liquidação, cancelamento, data de vencimento, delta de dias, estado da regra, expiração, associação de serviço e âmbito da política. Dados ausentes, ambíguos, desatualizados, revogados ou incompatíveis resultam em supressão.

O worker existente `deliver-domain-events` é composto pelo `plugin_worker` a 60 segundos, timeout de 30 segundos. A outbox local usa chave determinística; a Core outbox fornece deduplicação de enqueue. As stores são transacionais independentes: não se promete atomicidade cross-store nem entrega exactly-once. O status consultável fica limitado ao contexto cliente autorizado; status administrativo de Superadmin não é pedido nesta versão.

## Portas, scopes e serviços

- Portas existentes utilizadas: `core.plugin_storage`, `core.events`, `core.account_context`, `core.platform_context`, `core.service_entitlements`, `core.resource_authorization` e `context.services.audit`.
- APIs scoped utilizadas: `context.resources.resolve_service_id(...)` e `context.resources.discover(...)`.
- Serviço do aviso permitido: `accounting-manager.platform-billing`; `accounting-manager.tenant-books` não publica avisos nesta versão.
- Aprovação de leitura Registry continua separada: `resource_read_types=("financial-ledger",)` na composição confiável. Não derivar do adapter nem do manifesto.
- Worker: `deliver-domain-events`, 60 s / 30 s, usando o scheduler/lifecycle genérico existente.
- Não se solicita nova porta, permissão, scope, task ou alteração Core.

## Evidência e limitações

A suite usa parser, PluginManager, storage, Registry, event outbox, NotificationDispatcher e NotificationStore do Core atualizado. Os 68 testes passam. Contas/clientes são sintéticos; o mailer de teste é captura/rejeição e, neste candidato, a declaração de evento exclui o canal email. A suite prova D-10 apenas quando ativado explicitamente no fixture, regras desativadas por omissão, aviso manual, pagamentos parciais, liquidação/data alterada antes da entrega, revogação, replay idempotente, falhas e isolamento A/B. Também prova que o candidate não regista admin notification events nem cria inbox para Superadmins.

Os offsets são dias de calendário exatos: um worker que falhe o dia configurado não faz catch-up. Contactos externos de livros autónomos permanecem drafts locais. A API atual não permite polling de status pelo Superadmin. Catálogo de serviços/planos e anexos continuam fora do âmbito e não bloqueiam estes avisos.

Este documento é um pedido de aprovação, não uma aprovação nem ordem para instalar. Durante validação DEV, usar somente a política acima, contas sintéticas e email global desligado.
