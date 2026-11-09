# G50 Forge — preservação de sessão em rotas OAuth

## Âmbito e alterações

Base: `02a30ebe63f267c4b0e40c5dbcfd2000d489cafe`

Branch: `feature/g50-core-auth`.

Em `core/auth_routes.py`, os GET de início admin e cliente deixam de limpar a
sessão inteira. Removem apenas o contexto pendente (`login_mode`, destinos OAuth
e `context_target`) antes de definir o novo modo/destino. Se o provider falhar
ao iniciar, ou se o callback falhar por state, identidade ou provider, a factory
remove esse contexto pendente sem apagar identidade, token CSRF ou preferências
da sessão já autenticada.

Callbacks sem um `login_mode` válido continuam a responder 403 e não iniciam um
logout. Falhas de autenticação não chamam `oauth_flow.logout()` nem
`sessions.invalidate()`. O logout explícito continua a exigir identidade
autenticada e validação CSRF; a rotação/invalidação da sessão estabelecida após
login permanece responsabilidade da lifecycle injetada.

## Testes sintéticos

`tests/test_core_auth_routes.py`: 9 testes passaram com provider, state store,
identidades e sessões sintéticos. Foram acrescentadas regressões para sessão
autenticada preservada após início de login, falha do provider no início e na
troca, e callback sem contexto pendente válido. Não houve acesso a Google,
configuração operacional, serviços, nem alteração de `CoreOAuthFlow` ou store.

Comando: `python -m unittest discover -s tests -p 'test_core_auth_routes.py'`,
executado com `FLAREBO_LAB=1` e a venv local já existente da worktree G49 Inter;
nada foi instalado.

## Limites e estado

O ficheiro `G6` mencionado no pedido não existe nesta worktree (a pesquisa por
`G6*`/`*G6*` não encontrou correspondência). O `AGENTS.md` da worktree foi lido.
Não houve ligação de OAuth operacional, alteração de store, dashboard shell,
`clients.py`, `auth.py` ou serviços.

Ownership desta fatia: apenas `core/auth_routes.py`,
`tests/test_core_auth_routes.py` e `docs/core/G50-FORGE.md`. Sem merge, push ou
publicação. SHA final e estado da worktree são registados no handoff da tarefa.
