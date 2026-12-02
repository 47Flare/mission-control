# SFTP Manager — Assistant Actions

## Estado desta integração

O manifesto declara uma única ação MCP, `sftp-manager.hosting.inventory`, de leitura e limitada a um recurso Registry `hosting`. A implementação usa o `ClientContext` e a identidade fornecidos pelo Core, resolve novamente o alojamento através do Resource Registry, valida conta, estado e autorização, e consulta o repositório SFTP por conta, alojamento e utilizador. Não usa valores de autoridade fornecidos nos parâmetros. A lista tem limite de 100 registos e não faz reparações de relações Registry.

A projeção devolve apenas alojamento, endpoint/porta/fingerprint de host key e metadados mínimos dos acessos do utilizador autenticado. Não devolve chave pública, chave privada, credenciais, referência administrativa opaca, identidade do agente, caminhos, IDs locais da base SFTP ou dados de outros utilizadores. `include_revoked` é opcional e apenas inclui os acessos revogados do mesmo utilizador.

## Candidatos de escrita, ainda indisponíveis

O módulo contém handlers privados para criação, rotação de chave pública e revogação. Reutilizam `SftpManager.create_access`, `replace_key` e `revoke_access`; não introduzem transporte, credenciais, armazenamento de chaves ou caminhos de filesystem alternativos. **Não estão declarados no manifesto nem registados por `register_actions`; não podem ser invocados pelo catálogo MCP.** O único handler ativo continua a ser inventário.

| Candidato | Permission/capability | Recurso autorizado | Confirmação Core aceite pelo handler | Idempotência SFTP |
|---|---|---|---|---|
| `sftp-manager.hosting.create` | `sftp-manager:create` + `sftp-manager:view` | Hosting | `sensitive`, `destructive` ou `privileged` | UUID v5 determinístico do contexto Core e idempotency key |
| `sftp-manager.access.replace_key` | `sftp-manager:replace-key` + `sftp-manager:view` | Acesso SFTP e hosting relacionado | `sensitive`, `destructive` ou `privileged` | Mesmo vínculo determinístico; agente deduplica por operação |
| `sftp-manager.access.revoke` | `sftp-manager:revoke` + `sftp-manager:view` | Acesso SFTP e hosting relacionado | `destructive` ou `privileged` | Mesmo vínculo determinístico; agente deduplica por operação |

Cada chamada verifica plugin/ação/serviço, identidade autenticada, conta, referência tipada no `PluginActionContext`, confirmação host-owned e revisão da policy. Antes de cada mutação do agente e da publicação/limpeza Registry, volta a invocar a autorização Core. O `max_accesses` só é lido por `core.service_entitlements.limits_for_service("sftp-manager.access", permission="sftp-manager:create", context=...)`; ausência, erro ou limite inválido falham fechadamente. A associação ativa ao serviço continua a ser uma condição do Core.

O contexto OAuth candidato do Core (`services.assistant_action_context`) fornece contexto request-scoped e revalida autorização/grant. A branch SFTP não copia nem incorpora o Core e não altera as allowlists host-owned. A criação depende da release Core que forneça esse contrato e do host aprovar as capacidades/ações e classes de confirmação no seu catálogo privado. `confirmation_class` não é declarado pelo plugin até o parser host integrar oficialmente esse campo. As policies do host continuam obrigatórias; a classe observada pelo handler apenas tem de estar dentro do conjunto de impacto que a operação admite.

As escritas Registry existentes são provider-owned e verificam ownership, conta, serviço/tipo e revisão. O candidato usa apenas essas APIs do SDK. A validação local agora cobre a cadeia sintética handler → serviço de negócio → SQLite isolada → agente idempotente → Registry sintético, incluindo create/replay, rotação, revogação, A/B e resposta perdida após efeito remoto. Estado `unknown` é mantido quando o resultado remoto foi aplicado mas a confirmação/persistência/publicação seguinte ainda requer reconciliação. Isto **não** prova integração do broker MCP, confirmação de sessão+CSRF, autorização real do Core, persistência do receipt Core nem reconciliação operacional com um agente Linux real.

Nenhuma chave privada, token, referência administrativa ou caminho de jail é aceite/devolvido. Create/replace aceitam somente chave pública Ed25519; as respostas expõem apenas IDs Registry, hosting, label, username, fingerprint e endpoint autorizado. `account_id` e identidade não são parâmetros de ação.

## Compatibilidade e aprovação

O manifesto usa apenas o contrato do Core candidate: `operation`, `oauth_scope`, `service`, `result_schema`, schemas estritos, `effect`, `risk` e `confirmation_required`. Não declara `confirmation_class`. O manifesto e o handler foram validados com `parse_assistant_action` do checkout `mission-control-mcp-operations` em 2026-12-01.

A declaração não aprova nem ativa a ação. O host tem de aprovar `sftp-manager.hosting.inventory`, o plugin tem de estar ativo, e o Core revalida grant/capability, serviço, conta e recurso em cada chamada. Esta branch não foi publicada, instalada ou ativada no DEV; as três mutações continuam fora do manifesto e da allowlist.

## Testes

`tests/test_sftp_assistant_actions.py` verifica manifesto, inventário, escopo e ausência de registo mutável. `tests/test_sftp_assistant_action_mutations.py` usa SQLite temporária, agente e Registry sintéticos descartáveis para testar create/replay, replace, revoke, isolamento A/B, revalidação negada antes de tocar no agente, saída sem material secreto e recuperação com o mesmo operation ID após timeout pós-aplicação. `tests/test_sftp_manager.py` mantém a cobertura do serviço e do repositório.

`tests/vertical_sftp_core_candidate.py` é um teste manual opcional do Core candidate atual, fora da descoberta normal da suite. Ativa uma instância descartável do `PluginManager` Core com um manifesto e uma allowlist/política host-owned apenas em memória; um wrapper de teste regista os três handlers candidatos existentes, sem mudar o manifesto do plugin nem `register_actions`. O catálogo, o broker/HTTP OAuth, a confirmação com sessão+CSRF, o `PluginActionContext` do Core, o Registry e o agente usam os caminhos de código reais e fixtures descartáveis. Create, rotação e revogação passaram; um recurso da conta B foi recusado antes de chamar o agente; a auditoria registou as operações sem incluir material privado. O teste de falha simulada confirmou CSRF incorreto recusado (400), CSRF correto aprovado, estado `unknown` após timeout depois do efeito remoto e replay do receipt sem segunda chamada ao agente. Estas aprovações existem só nos objetos efémeros do teste: as mutações continuam fora do manifesto de distribuição e de qualquer allowlist host-owned persistente. O teste não instala/publica em DEV nem usa agente Linux real, demo6 ou alojamentos reais.
