# SFTP Manager — Assistant Actions

## Estado desta integração

Versão candidata local: `0.3.6`. Ainda não foi construída nem publicada.

O manifesto declara `sftp-manager.hosting.inventory` e os candidatos `sftp-manager.hosting.create`, `sftp-manager.access.replace_key` e `sftp-manager.access.revoke`. As operações de escrita só entram no catálogo quando o Plugin Manager host aprova cada ID e fornece a policy de confirmação correspondente; a declaração no manifesto, por si só, não concede autorização.

Inventário é de leitura e limitado ao recurso Registry `hosting`. Usa o `ClientContext` e a identidade fornecidos pelo Core, resolve novamente o alojamento pelo Resource Registry, valida conta, estado e autorização, e consulta o repositório SFTP por conta, alojamento e utilizador. Não aceita autoridade nos parâmetros. A lista tem limite de 100 registos e não repara relações Registry.

Com o contrato Core `AssistantActionContext` v1, o handler recebe o contexto explicitamente pela kwarg `assistant_action_context`, valida ação/capability/serviço/referência, usa `principal.identity` para limitar os acessos ao utilizador e chama `require_current()` antes e depois da leitura. O broker revalida o contexto lease-bound; contexto expirado ou recurso de outra conta falha fechado. Não são lidos campos de identidade ou callbacks de autorização fabricados pelo plugin.

A projeção devolve apenas alojamento, endpoint/porta/fingerprint de host key e metadados mínimos dos acessos do utilizador autenticado. Não devolve chaves, credenciais, referência administrativa opaca, identidade do agente, caminhos, IDs locais da base SFTP ou dados de outros utilizadores. `include_revoked` é opcional e apenas inclui os acessos revogados do mesmo utilizador.

## Candidatos de escrita, ainda indisponíveis

Os três handlers registados reutilizam `SftpManager.create_access`, `replace_key` e `revoke_access`; não introduzem transporte, credenciais, armazenamento de chaves ou caminhos de filesystem alternativos. Continuam invisíveis e indisponíveis se o host não os aprovar individualmente.

| Candidato | Permission/capability | Recurso autorizado | Confirmação Core aceite pelo handler | Idempotência SFTP |
|---|---|---|---|---|
| `sftp-manager.hosting.create` | `sftp-manager:create` + `sftp-manager:view` | Hosting | `sensitive`, `destructive` ou `privileged` | UUID v5 determinístico do contexto Core e idempotency key |
| `sftp-manager.access.replace_key` | `sftp-manager:replace-key` + `sftp-manager:view` | Acesso `sftp_access` e hosting relacionado | `sensitive`, `destructive` ou `privileged` | Mesmo vínculo determinístico; agente deduplica por operação |
| `sftp-manager.access.revoke` | `sftp-manager:revoke` + `sftp-manager:view` | Acesso `sftp_access` e hosting relacionado | `destructive` ou `privileged` | Mesmo vínculo determinístico; agente deduplica por operação |

Os handlers de escrita ainda dependem de uma versão posterior e mais rica de `assistant_action_context`: identidade, permissions, service ID, callbacks scoped de autorização e leitura de entitlement/quota. O Core `AssistantActionContext` v1 apenas expõe identidade de ação/conta/recurso e `require_current()`. Por isso as mutações permanecem sem prova de compatibilidade com v1 e devem ficar fora da allowlist host-owned. A confirmação persistente, idempotência e receipts continuam obrigatórios; não se substituem por verificações locais.

O inventário usa o contexto request-scoped do broker v1 pela kwarg. Esta branch não incorpora o Core nem altera allowlists host-owned persistentes. A descoberta depende do host aprovar a ação. As policies de confirmação das escritas são fornecidas pelo host; esta prova de inventário não aprova nem ativa essas operações.

As escritas Registry existentes são provider-owned e verificam ownership, conta, serviço/tipo e revisão. O plugin usa apenas essas APIs do SDK. A suite unitária de mutações cobre handler → serviço de negócio → SQLite isolada → agente idempotente → Registry sintético; não representa autorização do Core v1 para expor essas ações.

Nenhuma chave privada, token, referência administrativa ou caminho de jail é aceite/devolvido. Create/replace aceitam somente chave pública Ed25519; as respostas expõem apenas IDs Registry, hosting, label, username, fingerprint e endpoint autorizado. `account_id` e identidade não são parâmetros de ação.

## Compatibilidade e aprovação

O manifesto usa apenas o contrato do Core candidate: `operation`, `oauth_scope`, `service`, `result_schema`, schemas estritos, `effect`, `risk` e `confirmation_required`. Não declara `confirmation_class`. O manifesto e o handler foram validados com `parse_assistant_action` do checkout `mission-control-mcp-operations` em 2026-12-01.

A declaração não aprova nem ativa uma ação. O plugin tem de estar ativo, e o Core revalida grant/capability, serviço, conta e recurso em cada chamada. Os verticais usam allowlist e policies descartáveis apenas em memória. Esta branch não foi publicada, instalada ou ativada no DEV e não altera allowlists persistentes.

## Testes

`tests/test_sftp_assistant_actions.py` verifica o manifesto, schemas, inventário, escopo e handlers declarados; a exposição depende da aprovação do Plugin Manager Core. `tests/test_sftp_assistant_action_mutations.py` usa SQLite temporária, agente e Registry sintéticos descartáveis para testar create/replay, replace, revoke, isolamento A/B, revalidação negada antes de tocar no agente, saída sem material secreto e recuperação com o mesmo operation ID após timeout pós-aplicação. `tests/test_sftp_manager.py` mantém a cobertura do serviço e do repositório.

`tests/vertical_sftp_core_v1_inventory.py` executa o handler real de inventário pelo broker Core v1, com contexto lease-bound e fixtures sintéticas descartáveis. Confirma resultado positivo para A, recusa de hosting B antes de consultar o repositório e expiração do contexto depois da chamada.

`tests/vertical_sftp_http_oauth_v1.py` estende a prova pelo OAuth HTTP e pelo `PluginManager` real. Executa-se com `SFTP_CORE_CANDIDATE_ROOT` apontado para um snapshot Core isolado; a validação local usou `c29796b2b42f7b3db35989c5c25e12a7a06e0687`. Confirma que o catálogo contém apenas `sftp-manager.hosting.inventory`, que a chamada autenticada para A devolve o endpoint sintético permitido e que a chamada para hosting B é recusada antes de uma segunda consulta ao repositório. O wrapper observa o contexto durante a chamada e confirma que expira ao sair do handler. Os três handlers de escrita continuam fora da allowlist deste vertical; a prova não altera permissões host-owned, nem demonstra execução de mutações. O workflow `.github/workflows/sftp-inventory-oauth-v1.yml` executa este mesmo vertical num runner Linux com o snapshot Core fixado; a execução Linux fica pendente do resultado após publicação.

`tests/vertical_sftp_core_candidate.py` pertence a um Core candidate posterior, com outro contrato de confirmação/receipts, e não é evidência para o contrato v1. Nenhum acesso foi adicionado a policy host-owned persistente e não houve agente Linux real, demo6, alojamento real, instalação ou publicação em DEV.
