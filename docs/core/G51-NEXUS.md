# G51 Nexus — prova HTTP de seleção de conta

## Âmbito

- Base: `4ef013bd65a9d59baf96711f03ad020fab8db18a`
- Branch: `feature/g51-account-context-http`
- Paths autorizados: `tests/test_g51_account_context_http.py` e este relatório.
- Core, `clients.py` e ficheiros de outros agentes não foram alterados.

## Cobertura HTTP

O teste monta uma app Flask sintética com `core.auth_routes.create_auth_blueprint` e injeta explicitamente `LegacyAccountSelection()`. A identidade e a sessão são preparadas no teste com subject, memberships e SQLite temporária; OAuth não é iniciado nem chamado.

As seis provas exercitam página/seleção autorizada, factory sem port, CSRF inválido, par de conta não autorizado, `user_id` de browser ignorado, membership inativa, delegação revogada entre GET e POST e novo pedido após revogação do contexto já selecionado.

## Dependências e limites

O adapter reusa a authority `clients.py` através de `LegacyAccountSelection`; esta tarefa verifica a integração HTTP sem alterar `core/legacy_modules/account_selection.py` nem integrar o port no dashboard. Todos os dados são artificiais e limitados à SQLite temporária do runner G9.3.

Venv própria CPython 3.12.14 preparada offline da wheelhouse local; `pip check` passou. Os seis testes dirigidos passaram. `dev/test.ps1` passou: **808 executados, 791 aprovados, 17 ignorados, zero falhas/erros**. `git diff --check` passou.
