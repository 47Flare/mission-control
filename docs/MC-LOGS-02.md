# Servers Manager — MC-LOGS-02

Contrato consumido: **Plugin Audit and Technical Events v1.0**, publicado na
release `atlas-mc-logs-02-a4c7ea7` (Core API 1.1.0). O plugin usa exclusivamente
`context.services.audit.emit(...)` para eventos duráveis e `emit_log(...)` para
falhas técnicas. A Central oficial é `/dashboard/admin/logs-audit`.

## Eventos

| Evento | Origem no inventário | Resultado |
| --- | --- | --- |
| `resource.created` | Criação de servidor, VM/container, site, diretório, serviço ou base | `created` |
| `hosting.associated` | Registo de alojamento e associação ao anfitrião | `created` |
| `resource.updated` | Edição de qualquer entidade | `updated` |
| `association.changed` | Alteração das contas associadas | `updated` |
| `resource.status_changed` | Mudança de estado administrativo detetada na atualização | `updated` |
| `resource.removed` | Arquivo lógico de um recurso | `revoked` |
| `registry.sync_failed` | Falha de publicação/sincronização no Registry (stream técnico) | `unavailable` |
| `admin.operation_refused` | Recusa de acesso administrativo ou pedido inválido | `denied` |

Os eventos de inventário usam a outbox já existente. Não foi alterado o schema
privado (continua na versão 5). O payload legado é convertido numa projeção
allowlisted antes de sair do plugin. Só são enviados `resource_type`,
`resource_hash`, `operation`, `service` e, quando aplicável, `state`; não são
enviados nomes, caminhos privados, endpoints, IDs de conta, IDs locais ou IDs do
Registry. Falhas Registry incluem apenas o código sanitizado, sem texto de
exceção.

## Identidade e isolamento

Quando um recurso está associado a contas, cada evento durável é emitido uma
vez por conta, passando um `ClientContext` devolvido pelo resolver autorizado
do Core. A Central pseudonimiza a conta e permite filtrar os eventos pelo
contexto correto. Uma alteração de associação é visível às contas anterior e
atual; alterações posteriores só são emitidas para as contas ainda associadas.
Recursos sem conta produzem um evento administrativo sem contexto de conta.

`resource_hash` é `sha256/` seguido dos primeiros 24 hex de SHA-256 sobre
`47flare:servers-manager:local:<tipo>:<id-local>`. Identifica sempre um ID
**local do Servers Manager**. O ID `res_...` do Resource Registry nunca é usado
como hash, incluído no payload ou apresentado como ID local.

O estado de entrega por conta é guardado na linha da outbox privada, permitindo
retomar os destinatários ainda pendentes depois de uma falha parcial. O contrato
Core não oferece chave de idempotência para auditoria; uma interrupção no
intervalo entre a confirmação Core e o checkpoint local pode causar duplicação
em retry. A entrega é, portanto, recuperável com semântica at-least-once.

O SDK/Core pode recusar o evento antes de chegar ao plugin (por exemplo, falha
no guard CSRF ou autorização Core). Essas recusas ficam sob responsabilidade
dos eventos próprios do Core; o plugin só audita recusas que executam o seu
handler de autorização.
