# SFTP Manager — Assistant Actions

## Estado desta integração

Versão candidata local: `0.3.6`. Ainda não foi construída nem publicada.

O manifesto declara `sftp-manager.hosting.inventory` e os candidatos `sftp-manager.hosting.create`, `sftp-manager.access.replace_key` e `sftp-manager.access.revoke`. As operações de escrita só entram no catálogo quando o Plugin Manager host aprova cada ID e fornece a policy de confirmação correspondente; a declaração no manifesto, por si só, não concede autorização.

Inventário é de leitura e limitado ao recurso Registry `hosting`. Usa o `ClientContext` e a identidade fornecidos pelo Core, resolve novamente o alojamento pelo Resource Registry, valida conta, estado e autorização, e consulta o repositório SFTP por conta, alojamento e utilizador. Não aceita autoridade nos parâmetros. A lista tem limite de 100 registos e não repara relações Registry.

A projeção devolve apenas alojamento, endpoint/porta/fingerprint de host key e metadados mínimos dos acessos do utilizador autenticado. Não devolve chaves, credenciais, referência administrativa opaca, identidade do agente, caminhos, IDs locais da base SFTP ou dados de outros utilizadores. `include_revoked` é opcional e apenas inclui os acessos revogados do mesmo utilizador.

## Candidatos de escrita, ainda indisponíveis

Os três handlers registados reutilizam `SftpManager.create_access`, `replace_key` e `revoke_access`; não introduzem transporte, credenciais, armazenamento de chaves ou caminhos de filesystem alternativos. Continuam invisíveis e indisponíveis se o host não os aprovar individualmente.

| Candidato | Permission/capability | Recurso autorizado | Confirmação Core aceite pelo handler | Idempotência SFTP |
|---|---|---|---|---|
| `sftp-manager.hosting.create` | `sftp-manager:create` + `sftp-manager:view` | Hosting | `sensitive`, `destructive` ou `privileged` | UUID v5 determinístico do contexto Core e idempotency key |
| `sftp-manager.access.replace_key` | `sftp-manager:replace-key` + `sftp-manager:view` | Acesso `sftp_access` e hosting relacionado | `sensitive`, `destructive` ou `privileged` | Mesmo vínculo determinístico; agente deduplica por operação |
| `sftp-manager.access.revoke` | `sftp-manager:revoke` + `sftp-manager:view` | Acesso `sftp_access` e hosting relacionado | `destructive` ou `privileged` | Mesmo vínculo determinístico; agente deduplica por operação |

Cada chamada verifica plugin/ação/serviço, identidade autenticada, conta, referência tipada no `PluginActionContext`, confirmação host-owned e revisão da policy. As referências de acesso são resolvidas como `sftp_access`, relacionadas a exatamente um hosting autorizado e confirmadas contra o repositório SFTP local antes da operação. Antes de cada mutação do agente e da publicação/limpeza Registry, volta a invocar a autorização Core. `public_key` é `writeOnly` e o Core omite o valor na página de confirmação; nenhuma chave privada é aceite. A revogação exige ainda o parâmetro literal `confirm: true` e uma confirmação Core. O `max_accesses` só é lido por `core.service_entitlements.limits_for_service("sftp-manager.access", permission="sftp-manager:create", context=...)`; ausência, erro ou limite inválido falham fechadamente. A associação ativa ao serviço continua a ser uma condição do Core.

O contexto OAuth do Core candidate (`services.assistant_action_context`) fornece contexto request-scoped e revalida autorização/grant. Esta branch não incorpora o Core nem altera allowlists host-owned persistentes. A descoberta depende do host aprovar capabilities/ações e classes de confirmação no catálogo privado. `confirmation_class` não é declarado pelo plugin; as policies são fornecidas pelo host e o handler aceita apenas classes dentro do conjunto de impacto adequado a cada operação.

As escritas Registry existentes são provider-owned e verificam ownership, conta, serviço/tipo e revisão. O plugin usa apenas essas APIs do SDK. A suite unitária cobre a cadeia sintética handler → serviço de negócio → SQLite isolada → agente idempotente → Registry sintético. O vertical manual adicional cobre catálogo, ciclo PluginManager, OAuth/Core, confirmação sessão+CSRF, isolamento e receipt persistente do Core candidate. Ambos usam recursos sintéticos; não há ligação a agente Linux real.

Nenhuma chave privada, token, referência administrativa ou caminho de jail é aceite/devolvido. Create/replace aceitam somente chave pública Ed25519; as respostas expõem apenas IDs Registry, hosting, label, username, fingerprint e endpoint autorizado. `account_id` e identidade não são parâmetros de ação.

## Compatibilidade e aprovação

O manifesto usa apenas o contrato do Core candidate: `operation`, `oauth_scope`, `service`, `result_schema`, schemas estritos, `effect`, `risk` e `confirmation_required`. Não declara `confirmation_class`. O manifesto e o handler foram validados com `parse_assistant_action` do checkout `mission-control-mcp-operations` em 2026-12-01.

A declaração não aprova nem ativa uma ação. O plugin tem de estar ativo, e o Core revalida grant/capability, serviço, conta e recurso em cada chamada. Os verticais usam allowlist e policies descartáveis apenas em memória. Esta branch não foi publicada, instalada ou ativada no DEV e não altera allowlists persistentes.

## Testes

`tests/test_sftp_assistant_actions.py` verifica o manifesto, schemas, inventário, escopo e handlers declarados; a exposição depende da aprovação do Plugin Manager Core. `tests/test_sftp_assistant_action_mutations.py` usa SQLite temporária, agente e Registry sintéticos descartáveis para testar create/replay, replace, revoke, isolamento A/B, revalidação negada antes de tocar no agente, saída sem material secreto e recuperação com o mesmo operation ID após timeout pós-aplicação. `tests/test_sftp_manager.py` mantém a cobertura do serviço e do repositório.

`tests/vertical_sftp_core_candidate.py` é um teste manual opcional do Core candidate atual, fora da descoberta normal da suite. Ativa o `PluginManager` Core com o manifesto real do SFTP Manager e uma allowlist/policies host-owned descartáveis em memória; o plugin regista os seus handlers reais através de `PluginContext`. Catálogo, broker/HTTP OAuth, confirmação com sessão+CSRF, `PluginActionContext`, Registry e agente usam caminhos de código reais e fixtures descartáveis. Create, rotação e revogação passaram; um recurso da conta B foi recusado antes de chamar o agente; as chaves públicas `writeOnly` não apareceram na página de confirmação; auditoria não continha material de chave ou referências administrativas. O teste de falha simulada confirmou CSRF incorreto recusado (400), CSRF correto aprovado, estado `unknown` após timeout depois do efeito remoto e replay do receipt sem segunda chamada ao agente. Aprovações do teste não persistem; nenhum acesso foi adicionado à allowlist host-owned real. Não houve instalação/publicação em DEV nem uso de agente Linux real, demo6 ou alojamentos reais.
