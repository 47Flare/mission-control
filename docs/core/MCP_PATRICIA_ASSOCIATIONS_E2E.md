# DEV E2E: associações MCP para Patrícia

Este procedimento só começa depois de a release Core, o runtime MCP e as três wheels aprovadas estarem publicados e o Atlas confirmar a configuração host-owned. Os testes locais não substituem esta validação. Não usar contas de teste com dados de produção, não enumerar contas ou recursos e não alterar conteúdo alojado.

## Pré-condições

- Core, worker, Gateway e MCP ativos; health público Core/Gateway 200; composição aplicada sem drift.
- Catálogo MCP e as quatro policies exatas do runbook ativos. Sem wildcard, `servers-manager.database.associate_account` ou outras ações de escrita.
- Cliente MCP separado do login Dashboard, ligado a `https://mc.47flare.com/mcp` por OAuth Authorization Code + PKCE. Consentimento explícito apenas para `mcp:read` e `mcp:admin`; não copiar tokens entre clientes.
- Superadmin autenticado no Dashboard com sessão válida. A seleção de conta é feita no Core com POST+CSRF e nunca vem de `account_id` nos argumentos MCP.
- Registar o estado inicial sintético/operacional dos testes e confirmar que os recursos escolhidos não recebem uma mutação de provider. O comando de associação só pode criar a edge Registry.

## Percurso autorizado

1. Consultar a conta por pesquisa exacta limitada no Dashboard Superadmin. O endpoint deve responder apenas `0`, `1` ou `ambiguous` e emitir handle de seleção opaco; não abrir uma lista global. Só avançar se houver um único match de Patrícia.
2. Confirmar no UI Core a associação da conta à família OAuth MCP ativa. O Core verifica ator/sessão, família, consentimento prévio para a conta e estado ativo; se faltar consentimento, parar e refazer consentimento pelo fluxo OAuth oficial.
3. Distinguir explicitamente a conta de origem da conta Patrícia de destino. A origem tem de ser identificada por uma seleção/contexto Core autorizado e pela permissão viva do Superadmin para consultar os recursos desse serviço. Só então chamar `authorized_resources` para a conta de origem selecionada, com serviço canónico e limite bounded. A conta de destino Patrícia não serve como filtro de descoberta de recursos que ainda não lhe estão associados. Não pesquisar todas as contas/recursos; se a origem não for conhecida ou não estiver autorizada, parar e pedir a identificação pelo fluxo Core suportado. Não chamar providers/reconcile nem usar endpoints globais.
4. Confirmar que os recursos a associar já existem no Registry com os mesmos `resource_id` e provider/service canónicos. A leitura de `domain`, `database`, `site` e `hosting` não altera os registos nem consulta conteúdo DNS, SQL ou alojado.
5. Para cada edge individual, invocar somente a action correspondente, com o `resource_ref` de origem. O Core apresenta a seleção do destino numa página autenticada + CSRF; o Superadmin confirma o nome/recurso e o impacto de conceder acesso à conta destino. O destino não é argumento da ferramenta.
6. Depois da confirmação, verificar `associated` ou `already_associated`, sem IDs internos. Uma repetição do mesmo pedido/binding tem de devolver o receipt existente sem criar outra edge. Uma chave/binding diferente, recurso stale ou policy alterada deve ser negada.

## Matriz de teste publicado

Executar uma vez por tipo de recurso/action aprovado:

| Caso | Resultado esperado |
| --- | --- |
| Recurso Registry da conta origem, destino consentido, grants vivos | confirmação privilegiada; uma edge aditiva; owner/resource ID preservados |
| Mesmo pedido repetido ou resposta perdida após commit | resolver lê receipt Core; sucesso/replay sem novo dispatch ou segunda edge |
| Conta destino fora do consent set/família revogada | negar antes de executar; sem edge |
| Permissão Superadmin/serviço/entitlement/recurso revogado antes do claim | negar; sem efeito |
| Policy revision alterada entre pedido, GET, POST e execute | invalidar ticket em cada etapa; sem revelar alvo revogado |
| Utilizador cliente sem permissão efetiva/package/entitlement | só lê/gera ações dentro da própria conta e grants; não escolhe destino nem enumera outras contas |
| Referência de outra conta ou service/type trocado | negar; sem detalhes sobre a existência de outros recursos |
| Falha após commit Registry e antes do ack Core | claim `uncertain`; consulta read-only do receipt pelo mesmo command; nenhuma repetição cega |

Depois de cada caso, confirmar que a única alteração foi a edge de conta e receipt/audit correspondentes. Não alterar DNS, monitoring, database schemas/rows/users, ficheiros de sites, configuração de alojamento ou conteúdos. Eventos/logs/resultados não podem conter `command_id`, tokens, IDs de destino/edge, nomes de cliente, endereços de mailbox, query OAuth ou conteúdo de recursos. Se a auditoria ou o Registry não estiver acessível, parar e manter a ação indisponível.

## Evidência e rollback

Guardar apenas release/source hashes, wheel SHA-256, versão do catálogo, contagens de testes, status/health e reason codes sanitizados. A associação é aditiva e não remove o owner original; o rollback da aplicação consiste em revogar a edge específica pela via Core suportada, sob autorização equivalente e com receipt/audit, nunca editar SQLite manualmente. Para falha da release, usar os backups e rollback registados pelo promoter/deployer oficial. Não remover o consentimento ou alterar contas durante este E2E.
