# MC-LOGS-01 — Logs e Auditoria

## Âmbito

O Core agrega, em modo somente de leitura, projeções fixas dos sinks SQLite já existentes. A página `GET /dashboard/admin/logs-audit` exige identidade Superadmin autenticada e autorização `admin:core` em cada pedido. A rota antiga `/dashboard/admin/core/audit` redireciona para a nova página.

Nenhum endpoint altera ou apaga eventos. As consultas aceitam um período máximo de 90 dias, paginação limitada a 20 páginas e lotes limitados por fonte. As ligações são SQLite `mode=ro`, `query_only`, timeout de bloqueio curto e limite de execução. Na inicialização, o Core pode criar índices temporais aditivos nas tabelas de auditoria existentes; não modifica linhas. O worker existente, sob `plugin-operations.lock`, remove em lotes limitados registos anteriores à retenção.

## Fontes existentes expostas

| Fonte | Dados apresentados |
| --- | --- |
| `standalone.sqlite3` | Auditoria administrativa, autenticação local e recuperação de password (que já escreve no sink administrativo do Core). |
| `resource-authorizations.sqlite3` | Emissão, revalidação, negação e revogação com reason-codes permitidos; conta, ator e recurso são ligados por hashes. |
| `resource-registry.sqlite3` | Descoberta e operações já auditadas do Resource Registry. |
| `application-gateway.sqlite3` | Resultados/reasons do Gateway, método e target autorizados; identidades ficam pseudonimizadas. |
| `plugin-state.sqlite` | Eventos de ciclo de vida do Plugin Manager, incluindo request ID existente. A fonte permanece consultável mesmo quando o plugin está desativado. |

O payload de eventos, tokens, cookies, passwords, credenciais e endpoints não é lido. Só são projetados campos allowlisted e metadados sanitizados. IDs de recurso são apresentados como o hash curto que o sink já guarda; IDs de conta são substituídos pelo nome administrativo quando a associação hash corresponde a uma conta atual.

Na versão original desta central não existia um sink universal de auditoria dos plugins. Isso foi acrescentado pela MC-LOGS-02 e está publicado no DEV desde `atlas-mc-logs-02-a4c7ea7`: consulte o contrato atual [`PLUGIN_AUDIT_LOG_CONTRACT_V1.md`](PLUGIN_AUDIT_LOG_CONTRACT_V1.md). Plugins podem emitir explicitamente pelo port Core `context.services.audit`; o Core não lê stores privadas nem infere eventos. A outbox de notificações não é tratada como auditoria.

## Retenção

`CORE_AUDIT_RETENTION_DAYS` define retenção entre 30 e 3650 dias; por omissão são 365 dias. O worker existente executa a limpeza no máximo uma vez por dia, em lotes até 1000 por tabela, e volta a tentar após uma hora quando a fonte está ocupada. A limpeza de `plugin_state_events` só remove eventos antigos; o estado Desired/Applied e a revisão monotónica ficam intactos. Um retry de operação antiga continua sujeito à comparação de revisão e não pode reaplicar uma alteração histórica.

## Diagnóstico SQL Manager

O sink de Resource Authorization não guarda o ID bruto da base nem um correlation ID; guarda o hash curto de recurso e o reason-code. A interface permite filtrar por plugin, conta, período e correlation ID quando este existe, e apresenta o hash guardado completo (24 hex) para comparar com o hash do recurso sem consultar SQLite.

Uma única tentativa controlada através da sessão Superadmin já autenticada abriu a linha `e2a_20261122020702_db1`. O backend respondeu `authorization_revalidation_denied`, fase `revalidate`, HTTP lógico `admin_operation_denied`. No sink Core, na mesma janela, a sequência para o SQL Manager foi emissão autorizada, negação e revogação explícita, com o mesmo hash curto de recurso; o reason-code da negação foi `authorization_state_unavailable`. Antes da tentativa, não existia uma linha para esse recurso. O evento não tem correlation ID, por isso a associação resulta da única operação controlada e da sequência temporal, não de um identificador retroativo.

`authorization_state_unavailable` é o reason-code efetivamente registado. A implementação fail-closed de `revalidate` usa esse código quando ocorre uma exceção interna e não regista o texto da exceção; assim, a auditoria atual não permite distinguir uma falha de leitura do estado de outra exceção interna. Não se alteraram permissões nem se contornou a revalidação.

## Limitações

- A interface só agrega os sinks listados; um plugin que mantenha auditoria numa store privada requer futura emissão para o contrato Core, sem dependência entre plugins.
- Nem todos os eventos antigos têm correlation ID. A central não cria IDs retroativamente.
- A consulta por conta em logs que só guardam hashes exige a correspondência com uma conta ainda existente no Core.
- O intervalo por pesquisa é limitado a 90 dias; a retenção é independente e configurável.
