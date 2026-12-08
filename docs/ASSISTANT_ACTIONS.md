# SFTP Manager — Assistant Actions

## Estado desta integração

Versão candidata local: `0.3.7`. Ainda não foi construída nem publicada.

O manifesto declara `sftp-manager.hosting.inventory` e os candidatos `sftp-manager.hosting.create`, `sftp-manager.access.replace_key` e `sftp-manager.access.revoke`. As operações de escrita só entram no catálogo quando o Plugin Manager host aprova cada ID e fornece a policy de confirmação correspondente; a declaração no manifesto, por si só, não concede autorização.

Inventário é de leitura e limitado ao recurso Registry `hosting`. Usa o `ClientContext` e a identidade fornecidos pelo Core, resolve novamente o alojamento pelo Resource Registry, valida conta, estado e autorização, e consulta o repositório SFTP por conta, alojamento e utilizador. Não aceita autoridade nos parâmetros. A lista tem limite de 100 registos e não repara relações Registry.

Com o contrato Core `AssistantActionContext` v1, todos os handlers registados recebem `assistant_action_context` explicitamente. O plugin valida a ação/capability/serviço/recurso e chama `require_current()` antes da operação e imediatamente antes de cada efeito. A identidade e o `ClientContext` vêm dos argumentos do broker; o plugin não procura identidade, permissions, service ID nem callbacks de autorização em campos que o contexto v1 não publica. O Core volta a validar a ação no lease OAuth. As leituras adicionais do Resource Registry usam a porta scoped autorizada e pedem separadamente `sftp-manager:view`.

A projeção devolve apenas alojamento, endpoint/porta/fingerprint de host key e metadados mínimos dos acessos do utilizador autenticado. Não devolve chaves, credenciais, referência administrativa opaca, identidade do agente, caminhos, IDs locais da base SFTP ou dados de outros utilizadores. `include_revoked` é opcional e apenas inclui os acessos revogados do mesmo utilizador.

## Candidatos de escrita, ainda indisponíveis

Os três handlers registados reutilizam `SftpManager.create_access`, `replace_key` e `revoke_access`; não introduzem transporte, credenciais, armazenamento de chaves ou caminhos de filesystem alternativos. Continuam invisíveis e indisponíveis se o host não os aprovar individualmente.

| Candidato | Permission/capability | Recurso autorizado | Confirmação Core | Idempotência SFTP |
|---|---|---|---|---|
| `sftp-manager.hosting.create` | `sftp-manager:create` + `sftp-manager:view` | Hosting | `confirmation_required=true`; gate/policy host-owned | UUID v5 determinístico da conta, principal, ação, recurso e idempotency key |
| `sftp-manager.access.replace_key` | `sftp-manager:replace-key` + `sftp-manager:view` | Acesso `sftp_access` e hosting relacionado | `confirmation_required=true`; gate/policy host-owned | Mesmo vínculo determinístico; agente deduplica por operação |
| `sftp-manager.access.revoke` | `sftp-manager:revoke` + `sftp-manager:view` | Acesso `sftp_access` e hosting relacionado | `confirmation_required=true`; gate/policy host-owned | Mesmo vínculo determinístico; agente deduplica por operação |

Os handlers de escrita foram alinhados ao contexto v1 e usam `principal.identity`, `client`, `resource_id` e `require_current()`. A conta é derivada do `ClientContext` OAuth selecionado pelo Core e validada contra o recurso Registry; o contrato v1 não promete uma referência separada `("account", account_id)` em `resource_refs`. A criação consulta o limite pela porta pública `core.service_entitlements.limits_for_service("sftp-manager.access", permission="sftp-manager:create", context=client)`. No runtime OAuth do Core, a porta fica limitada ao `AssistantActionLease` ativo; a permissão do entitlement e a associação ativa do serviço são verificadas separadamente. A leitura Registry de `sftp-manager:view` também passa pela autorização Core scoped. O vertical HTTP comprova a leitura de quota para a conta sintética A. Confirmação persistente e receipts são responsabilidade do broker/Core; o handler não inventa uma policy local.

As quatro ações continuam sujeitas a aprovação host-owned individual; a branch não incorpora o Core nem altera allowlists persistentes. A descoberta depende do host aprovar a ação e o cliente possuir o scope OAuth correspondente. O vertical de integração aprova temporariamente em memória apenas `hosting.inventory` e `hosting.create`; exercita create pelo formulário de confirmação Core e recibo/idempotência. Replace e revoke permanecem fora do catálogo até verticais individuais.

As escritas Registry existentes são provider-owned e verificam ownership, conta, serviço/tipo e revisão. O plugin usa apenas essas APIs do SDK. A suite unitária de mutações cobre handler → serviço de negócio → SQLite isolada → agente idempotente → Registry sintético; não representa autorização do Core v1 para expor essas ações.

Nenhuma chave privada, token, referência administrativa ou caminho de jail é aceite/devolvido. Create/replace aceitam somente chave pública Ed25519; as respostas expõem apenas IDs Registry, hosting, label, username, fingerprint e endpoint autorizado. `account_id` e identidade não são parâmetros de ação.

## Compatibilidade e aprovação

O manifesto usa apenas os campos do contrato Core v1: `operation`, `oauth_scope`, `service`, `result_schema`, schemas estritos, `effect`, `risk` e `confirmation_required`. Não declara `confirmation_class`, que não existe no snapshot Core fixado para o vertical. O contrato de contexto e a integração foram validados contra `codex/mcp-expansion-host-lifecycle-integration` em `03b2237d13192568885dad69076d9539f6281b08`.

A declaração não aprova nem ativa uma ação. O plugin tem de estar ativo, e o Core revalida grant/capability, serviço, conta e recurso em cada chamada. Os verticais usam allowlist e policies descartáveis apenas em memória. Esta branch não foi publicada, instalada ou ativada no DEV e não altera allowlists persistentes.

## Testes

`tests/test_sftp_assistant_actions.py` verifica o manifesto, schemas, inventário, escopo e handlers declarados; a exposição depende da aprovação do Plugin Manager Core. `tests/test_sftp_assistant_action_mutations.py` usa SQLite temporária, agente e Registry sintéticos descartáveis para testar create/replay, replace, revoke, isolamento A/B, revalidação negada antes de tocar no agente, saída sem material secreto e recuperação com o mesmo operation ID após timeout pós-aplicação. `tests/test_sftp_manager.py` mantém a cobertura do serviço e do repositório.

`tests/vertical_sftp_core_v1_inventory.py` executa o handler real de inventário pelo broker Core v1, com contexto lease-bound e fixtures sintéticas descartáveis. Confirma resultado positivo para A, recusa de hosting B antes de consultar o repositório e expiração do contexto depois da chamada.

`tests/vertical_sftp_http_oauth_v1.py` estende a prova pelo OAuth HTTP e pelo `PluginManager` real. Executa-se com `SFTP_CORE_CANDIDATE_ROOT` apontado para um snapshot Core isolado; o workflow fixa `codex/mcp-expansion-host-lifecycle-integration` em `03b2237d13192568885dad69076d9539f6281b08`. Confirma inventário autorizado de A, recusa de hosting B antes de consultar o repositório e quota verificada separadamente no lease OAuth. Aprova apenas `hosting.inventory` e `hosting.create` em memória de teste; a criação usa OAuth `mcp:write`, confirmação CSRF do Core e execução aprovada. Confirma resultado/receipt, repetição idempotente sem segunda chamada ao agente e recusa de replace/revoke, que continuam fora do catálogo. O scope OAuth precisa incluir `mcp:write` para o catálogo expor create; com apenas `mcp:read`, a omissão é o comportamento correto do Core. O workflow executa este vertical em Linux.

`tests/test_sftp_assistant_action_mutations.py` testa os handlers com apenas os campos públicos do contrato v1, Registry/SQLite e agente sintéticos. Cobre criação, replay, replace, revoke, isolamento, lease revogado antes do efeito, resultado incerto/reconciliação após timeout e falha fechada antes de reservar acesso quando não há agente. O vertical HTTP cobre confirmação/execução/receipt somente para create; replace e revoke não são aprovados. Simula também resposta perdida depois de o agente aplicar create: o receipt v4 relido por uma nova instância SQLite persiste como `uncertain`, o Core invoca o resolver e a repetição de `execute-approved` não chama o agente uma segunda vez.

## Limite de recuperação do create

O Core `AssistantActionContext` v1 não inclui `command_id` nem `binding_digest`, mas quando uma ação regista `receipt_resolver`, o broker passa estes dois valores privados ao handler e ao resolver; o contrato usado está em Core `52babd4e89cb21478cb30276157bbbafa6a133fd`. Assim o create consegue gravar uma associação durável entre claim Core e operação SFTP sem expor o command ID no resultado. O schema local do SFTP passa de v3 para v4 e cria `sftp_assistant_action_receipts`; a migração é aditiva e explícita via `initialize_schema()` host-owned.

O resolver devolve o resultado sanitizado apenas quando o plugin persistiu conclusão após agente e publicação Registry. Se o processo cair antes dessa gravação, se a operação ficar pending/unknown ou se o agente aplicar a chave e perder-se a resposta, o resolver informa `uncertain`. O Core não redispatcha a operação e o agente não recebe uma segunda chamada. O protocolo SFTP atual não oferece uma consulta read-only por command/operation ID que permita provar o estado remoto após esse crash. Portanto create **não é crash-recoverable**: operações incertas exigem reconciliação administrativa e não devem ser repetidas automaticamente. O resolver protege receipts de conclusões duráveis e evita duplicação; não prova nem repara efeitos remotos incertos.

`tests/vertical_sftp_core_candidate.py` pertence a um Core candidate posterior, com outro contrato de confirmação/receipts, e não é evidência para o contrato v1. Nenhum acesso foi adicionado a policy host-owned persistente e não houve agente Linux real, demo6, alojamento real, instalação ou publicação em DEV.
