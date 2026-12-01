# SFTP Manager — Assistant Actions

## Estado desta integração

O manifesto declara uma única ação MCP, `sftp-manager.hosting.inventory`, de leitura e limitada a um recurso Registry `hosting`. A implementação usa o `ClientContext` e a identidade fornecidos pelo Core, resolve novamente o alojamento através do Resource Registry, valida conta, estado e autorização, e consulta o repositório SFTP por conta, alojamento e utilizador. Não usa valores de autoridade fornecidos nos parâmetros. A lista tem limite de 100 registos e não faz reparações de relações Registry.

A projeção devolve apenas alojamento, endpoint/porta/fingerprint de host key e metadados mínimos dos acessos do utilizador autenticado. Não devolve chave pública, chave privada, credenciais, referência administrativa opaca, identidade do agente, caminhos, IDs locais da base SFTP ou dados de outros utilizadores. `include_revoked` é opcional e apenas inclui os acessos revogados do mesmo utilizador.

## Ações de escrita indisponíveis

Criação, revogação e rotação **não são registadas** em `assistant_actions` nesta versão. Os serviços existentes `SftpManager.create_access`, `revoke_access` e `replace_key` têm operações duráveis e deduplicadas no repositório do plugin, com estados pendentes e reconciliação do agente. No entanto, os ports usados durante o fluxo não são todos seguros para um contexto OAuth:

- `core.service_entitlements.limits_for_service` não tem contrato OAuth-aware; a implementação atual requer contexto de sessão para aplicar `max_accesses`. A ação create não pode omitir este limite nem simular uma sessão.
- As escritas do `ResourceRegistryView` (`register`, `update`/`invalidate`, `relate`/`unrelate`) não aceitam o `ClientContext` explícito, ao contrário das leituras `discover`, `get` e `related`. As mutações existentes atualizam o agente e o repositório e depois publicam/invalidam o Registry; falhar essa etapa pode deixar estado parcial. Não é seguro expor revoke/replace até estas escritas aceitarem o contexto OAuth ou existir uma operação host-owned equivalente.

Todas as mutações exigiriam a confirmação persistente do Core e continuariam a reutilizar o mesmo registo de operação/idempotência e a reconciliação do agente. A chave privada nunca pode entrar no modelo ou na resposta MCP. A eventual chave pública usada em rotação não substitui os controlos de confirmação e autorização.

## Compatibilidade e aprovação

O manifesto usa apenas o contrato do Core candidate: `operation`, `oauth_scope`, `service`, `result_schema`, schemas estritos, `effect`, `risk` e `confirmation_required`. Não declara `confirmation_class`. O manifesto e o handler foram validados com `parse_assistant_action` do checkout `mission-control-mcp-operations` em 2026-12-01.

A declaração não aprova nem ativa a ação. O host tem de aprovar `sftp-manager.hosting.inventory`, o plugin tem de estar ativo, e o Core revalida o grant/capability, serviço, conta e recurso em cada chamada. Esta implementação não foi publicada, instalada ou ativada no DEV.

## Testes

`tests/test_sftp_assistant_actions.py` usa alojamentos e acessos sintéticos descartáveis. Verifica declaração/manifesto, resolução de conta e alojamento, filtragem por utilizador, recusa de recursos cruzados ou inativos, parâmetros estritos, saída sem segredos e ausência de handlers mutáveis. Não estabelece ligação a agentes nem altera demo6 ou qualquer alojamento real.
