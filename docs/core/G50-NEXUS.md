# G50 Nexus — AccountSelectionPort

## Contrato

`core/legacy_modules/account_selection.py` implementa estruturalmente o protocolo `AccountSelectionPort` de `core/auth_routes.py`, com `contexts()`, `current_context()` e `select(context_client_id, access_client_id)`. A implementação é entregue sem integração em `core/dashboard.py`.

O utilizador é sempre obtido da sessão atual por `clients.current_user()`. Não existe argumento de user ID na API chamada pelo browser. Os IDs de conta/acesso submetidos são seletores: têm de corresponder a um par devolvido por `clients.user_contexts(user_id)`. Antes e depois da seleção, o adapter usa `clients.set_user_context(...)` e `clients.current_account_context(required=False)` para revalidar o estado corrente.

## Autoridade e dependências

- `clients.py` continua a ser a única autoridade para identidade ativa, memberships, contas ativas, grants de módulos, delegações e versão/revogação de sessão.
- O adapter não abre ligações SQLite, não contém SQL e não mantém estado próprio. A dependência pode ser injetada em testes; em runtime, o módulo `clients` é importado sob pedido.
- `core.auth_routes.AccountSelectionPort` é satisfeito por duck typing; o Dashboard não é montado nem alterado nesta missão.
- Os contextos devolvidos são projeções allowlisted para a UI: IDs do contexto/acesso, nomes e indicador de delegação.

## Evidência G6 e limites

Foram lidos `AGENTS.md`, `docs/agents/README.md` e `docs/agents/HANDOFF_TEMPLATE.md`. Os registos G6 são históricos e orientam a preservação/transferência de trabalho; não atribuem ownership destes três paths ao adapter Nexus. A execução operacional permanece fora do âmbito.

Testes usam a fixture do painel com SQLite temporária do runner e identidades sintéticas. A venv própria foi preparada offline a partir da wheelhouse local, CPython 3.12.14; `pip check` passou. `dev/test.ps1` passou com **792 executados, 775 aprovados, 17 ignorados e zero falhas/erros**. Não houve acesso a dados/clientes reais. A integração deste port no Dashboard e qualquer mudança nos fluxos de autenticação permanecem para outra tarefa.
