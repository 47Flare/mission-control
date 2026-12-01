# SFTP Manager — Assistant Actions

## Estado desta integração

O manifesto declara uma única ação MCP, `sftp-manager.hosting.inventory`, de leitura e limitada a um recurso Registry `hosting`. A implementação usa o `ClientContext` e a identidade fornecidos pelo Core, resolve novamente o alojamento através do Resource Registry, valida conta, estado e autorização, e consulta o repositório SFTP por conta, alojamento e utilizador. Não usa valores de autoridade fornecidos nos parâmetros. A lista tem limite de 100 registos e não faz reparações de relações Registry.

A projeção devolve apenas alojamento, endpoint/porta/fingerprint de host key e metadados mínimos dos acessos do utilizador autenticado. Não devolve chave pública, chave privada, credenciais, referência administrativa opaca, identidade do agente, caminhos, IDs locais da base SFTP ou dados de outros utilizadores. `include_revoked` é opcional e apenas inclui os acessos revogados do mesmo utilizador.

## Ações de escrita indisponíveis

Criação, revogação e rotação **não são registadas** em `assistant_actions` nesta versão. Os serviços existentes `SftpManager.create_access`, `revoke_access` e `replace_key` têm operações duráveis e deduplicadas no repositório do plugin, com estados pendentes e reconciliação do agente. O bloqueio operacional identificado para create é:

- `core.service_entitlements.limits_for_service` na base atualmente integrada não reconhece o contexto de execução OAuth do broker. O Atlas tem um candidato local `feature/mcp-service-entitlements-oauth` em revisão, HEAD `8e116a2`, com alterações adicionais ainda não commitadas. Essas alterações criam um scope de entitlement por ação e revalidam a permissão do serviço; não foram incorporadas porque o Atlas ainda não coordenou/confirmou a integração. Create não pode omitir `max_accesses` nem simular uma sessão.
- As leituras Registry do fluxo usam `context.resources.discover/get/related` com o `ClientContext` entregue pelo broker. No runtime OAuth, `_ExternalIdentityService` e `_ExternalClientContext` resolvem a conta a partir do principal e da conta OAuth selecionada; o plugin liga a identidade ao mesmo contexto antes de revalidar a permissão. Os métodos de escrita Registry (`register`, `update`/`invalidate`, `relate`/`unrelate`) são operações provider-owned sem parâmetro `ClientContext`: validam o provider/época, ownership, conta, tipos, serviços e revisão. Isto é diferente de uma escrita autorizada diretamente por sessão. A sua ausência de `context=` não é, isoladamente, uma lacuna OAuth; antes de expor mutações, falta testar o percurso completo Core action → handler → operação pendente/outbox SFTP → agente → escrita Registry e recuperação após falha.

Todas as mutações exigiriam `confirmation_required: true` e o ledger persistente do Core. Os métodos do SFTP Manager requerem `operation_id` UUID, ao passo que a chave de idempotência do broker tem um formato diferente. O handler terá de derivar um UUID estável com namespace a partir do ator, ação, recurso e idempotency key do Core; não deve gerar um UUID aleatório por repetição. O repositório SFTP já persiste operações e o agente deduplica por `operation_id`, permitindo reconciliar falhas entre os estados `pending`/`active`/`revoked`. Ainda é necessário testar repetição e recuperação entre o ledger do broker, a operação do repositório, o agente e a publicação Registry antes de publicar handlers mutáveis. A chave privada nunca pode entrar no modelo ou na resposta MCP. A eventual chave pública usada em rotação não substitui os controlos de confirmação e autorização.

## Compatibilidade e aprovação

O manifesto usa apenas o contrato do Core candidate: `operation`, `oauth_scope`, `service`, `result_schema`, schemas estritos, `effect`, `risk` e `confirmation_required`. Não declara `confirmation_class`. O manifesto e o handler foram validados com `parse_assistant_action` do checkout `mission-control-mcp-operations` em 2026-12-01.

A declaração não aprova nem ativa a ação. O host tem de aprovar `sftp-manager.hosting.inventory`, o plugin tem de estar ativo, e o Core revalida o grant/capability, serviço, conta e recurso em cada chamada. Esta implementação não foi publicada, instalada ou ativada no DEV.

## Testes

`tests/test_sftp_assistant_actions.py` usa alojamentos e acessos sintéticos descartáveis. Verifica declaração/manifesto, resolução via `RegistryHostingResolver`, passagem do contexto OAuth às leituras Registry, ligação da identidade à mesma conta, filtragem por utilizador, recusa de recursos cruzados ou inativos, parâmetros estritos, saída sem segredos e ausência de handlers mutáveis. Os testes Core de Resource Registry cobrem os métodos de leitura com contexto e isolamento A/B. Não estabelece ligação a agentes nem altera demo6 ou qualquer alojamento real.
