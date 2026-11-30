# MCP M2 — revisão técnica Atlas (2026-11-30)

## Decisão

**Revisão de segurança local favorável à integração seletiva e push normal; sem aprovação para deployment DEV nesta fase.** A branch seletiva foi preparada sobre o HEAD ativo `2519479b`; o diff não inclui as alterações fora de âmbito da branch candidata. O runbook não define serviço/ingress host-owned para o MCP; não promover a branch inteira nem improvisar operação remota.

## Referências e estado observado

- Commits fonte revistos: Core `32ef09ae51ba06adc4364b173414158ea6815344`, `838ccddcb9c887817c8226e6414afad2fe484835`, `4e161a493385ec6a402bf8a3cbcce2732e8f285d`; MCP `3b7af07b8e844ea661d7df693ac534d1dd451010`, `a4b8146e78d955ebe3fb88515fe7114a90a5c34a`.
- Branch seletiva preparada: `integration/mission-control-mcp-m2-core-auth`, base `2519479b6fdfb6a1581e30e68a32775cbaf38a9b`.
- Commits reaplicados na branch seletiva: Core `909e68c`, `96c9b0c`, `4c599a5`; MCP `af498cc`, `93c381b`.
- A branch original `feature/mission-control-mcp-m2-core-auth` permanece separada e sem alterações; a nota original Atlas continua fora dela.
- DEV consultado em 2026-11-30: `atlas-package-service-bindings-v10-2519479`, commit `2519479b6fdfb6a1581e30e68a32775cbaf38a9b`; Core/worker ativos, health 200 e oito plugins Desired=Applied=Active.

## Revisão de segurança

- O desenho separa o Authorization Server do processo MCP. A identidade vem da sessão autenticada pelo Core; introspection usa segredo servidor-a-servidor, não entregue ao cliente MCP.
- Authorization Code usa PKCE S256, redirect URI registado, `state`, consentimento com CSRF e scope apenas `mcp:read`. As cinco ferramentas MCP são read-only e cada chamada revalida sessão/grants via adapter Core.
- Foram corrigidas e cobertas a enumeração de contas Superadmin (conta ativa e grant efetivo `admin:accounts:view` exigidos por conta), a exibição dos redirect URIs registados no consentimento e a pseudonimização do actor no fallback de auditoria.
- A falha inicialmente identificada era real: a sequência Authlib validava o code, gravava tokens e só depois o marcava consumido; pedidos concorrentes podiam atravessar essa janela. A correção reclama o code atomicamente após validação completa, associa tokens ao digest do code, revoga tokens ligados em replay e mantém tombstones enquanto há tokens associados. Um save que perca a corrida verifica o estado do code dentro da transação antes de inserir tokens.
- Não encontrei evidência nos testes revistos de autorização por papel sem contexto, leitura cruzada entre contas ou ferramenta mutável exposta. Isto é revisão local e testes sintéticos, não uma prova de deployment.

## Validação executada na branch seletiva

- `tests.test_core_external_oauth` + `plugins/mission_control_mcp.tests.test_server`: 22/22 aprovados; `py_compile` e `git diff --check` passaram.
- Troca concorrente normal de authorization code: 60/60 repetições aprovadas nesta execução local; teste determinístico claim→replay→save: 20/20. O Atlas relata 100/100 para a repetição independente.
- Regressões ativas `tests.test_core2_phase_b` + `tests.test_standalone_google_configuration`: 54/54 aprovados após instalar na venv local a dependência já declarada `requests==2.34.2`.
- `tests.test_password_recovery`: 5/7 passaram; os mesmos dois casos falharam no HEAD integrado e num checkout limpo de `2519479`: `test_route_requires_csrf_and_returns_generic_response` recebeu zero submissões (esperava uma) e `test_failed_email_cancels_token_and_origin_is_configured_not_host_derived` falhou ao indexar a lista vazia. A causa reproduzida é anterior ao M2: o handler da base ativa passa `language=...` a `send_password_reset`, enquanto a fixture `FakeMailer` não aceita esse argumento. Não foi alterado código de password recovery; a falha é idêntica no baseline e na integração.
- Os testes são locais/sintéticos. Não houve login Google real por cliente externo, consentimento contra DEV, chamada a `/mcp` pública ou verificação de revogação num serviço ativo.

## Integração e publicação

A branch candidata antiga partia de `f51cda9`; a branch de integração atual parte diretamente do commit DEV ativo `2519479`. Foram reaplicados apenas 13 ficheiros M2 em cinco commits; as remoções/alterações alheias da comparação integral da branch candidata não foram transportadas.

O runbook `MCP_M2_DEV_DEPLOYMENT_RUNBOOK.md` confirma que `plugin-dev.ps1` só instala wheels de plugins e que não há lifecycle/supervisor ou ingress host-owned documentado para o processo MCP. Também exige confirmação do mecanismo de promoção/rollback Core. Sem estes contratos operacionais, não há deployment seguro para `https://mc.47flare.com/mcp`.

**Estado:** integração seletiva local validada; push normal pendente da operação Git. Não houve alteração DEV ou deployment. O deployment exige mecanismo host-owned verificável para serviço isolado, secrets, rota TLS, health e rollback, e E2E real com cliente MCP externo.
