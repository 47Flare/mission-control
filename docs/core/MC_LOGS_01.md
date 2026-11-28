# MC-LOGS-01 — Logs e Auditoria

## Âmbito

O Core agrega, em modo somente de leitura, projeções fixas dos sinks SQLite já existentes. A página `GET /dashboard/admin/logs-audit` exige identidade Superadmin autenticada e autorização `admin:core` em cada pedido. A rota antiga `/dashboard/admin/core/audit` redireciona para a nova página.

Nenhum endpoint altera ou apaga eventos. As consultas aceitam um período máximo de 90 dias, paginação limitada a 20 páginas e lotes limitados por fonte. As fontes de auditoria são abertas em SQLite `mode=ro`, com `query_only`, timeout de bloqueio curto e limite de execução. Esta publicação não cria índices, não aplica retenção e não escreve nas SQLite.

## Fontes existentes expostas

| Fonte | Dados apresentados |
| --- | --- |
| `standalone.sqlite3` | Auditoria administrativa, autenticação local e recuperação de password (que já escreve no sink administrativo do Core). |
| `resource-authorizations.sqlite3` | Emissão, revalidação, negação e revogação com reason-codes permitidos; conta, ator e recurso são ligados por hashes. |
| `resource-registry.sqlite3` | Descoberta e operações já auditadas do Resource Registry. |
| `application-gateway.sqlite3` | Resultados/reasons do Gateway, método e target autorizados; identidades ficam pseudonimizadas. |
| `plugin-state.sqlite` | Eventos de ciclo de vida do Plugin Manager, incluindo request ID existente. A fonte permanece consultável mesmo quando o plugin está desativado. |

O payload de eventos, tokens, cookies, passwords, credenciais e endpoints não é lido. Só são projetados campos allowlisted e metadados sanitizados. IDs de recurso são apresentados como o hash curto que o sink já guarda; IDs de conta são substituídos pelo nome administrativo quando a associação hash corresponde a uma conta atual.

Plugins não precisam de alterações para esta versão. Não existe um sink universal de auditoria dos oito plugins: eventos privados de plugins não são inferidos nem lidos diretamente. Só aparecem eventos já persistidos em fontes Core suportadas. A outbox de notificações não é tratada como auditoria.

## Diagnóstico SQL Manager

O sink de Resource Authorization não guarda o ID bruto da base nem um correlation ID; guarda o hash curto de recurso e o reason-code. A interface permite filtrar por plugin, conta, período e correlation ID quando este existe, e apresenta o hash guardado completo (24 hex) para comparar com o hash do recurso sem consultar SQLite.

Foi registado anteriormente que uma tentativa controlada para a base sintética `e2a_20261122020702_db1` devolveu `authorization_revalidation_denied` no plugin. A leitura reportada do sink Core apontou `authorization_state_unavailable` na fase de revalidação, sem correlation ID; essa observação ainda deve ser confirmada pela Central no runtime ativo antes de ser tratada como diagnóstico final.

Se a Central confirmar `authorization_state_unavailable`, isso identifica a recusa fail-closed do estado de autorização, mas não a exceção interna subjacente. A mensagem de exceção nunca deve ser registada; qualquer diagnóstico adicional deve manter uma lista allowlisted de etapas/códigos sanitizados. Não se alteraram permissões nem se contornou a revalidação.

## Limitações

- A interface só agrega os sinks listados; um plugin que mantenha auditoria numa store privada requer futura emissão para o contrato Core, sem dependência entre plugins.
- Nem todos os eventos antigos têm correlation ID. A central não cria IDs retroativamente.
- A consulta por conta em logs que só guardam hashes exige a correspondência com uma conta ainda existente no Core.
- O intervalo por pesquisa é limitado a 90 dias.
