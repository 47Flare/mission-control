# G57 Prism — Connection factory das preferências

## Proveniência

- Base G56 confirmada: `642c2649ff36954d08b04645a34697b77b66c29c`.
- Branch: `feature/g57-preferences-comparison`.
- Artefactos: `tests/test_g57_preferences_connection_parity.py`, `G57-preferences-connection-parity.json`.
- Os testes usam apenas o `CLIENTS_DB` descartável criado pela fixture `test_panel`, com uma tabela e linhas artificiais próprias.

## Resultado da integração da API

O contrato indicado pelo Nexus é `flask_clients_connection_factory()` em `core.legacy_modules.dashboard_preferences_store`, como context manager de zero argumentos. Essa função não existia na base G56 usada pela worktree Prism. Depois da integração Nexus, o símbolo ficou disponível na central e a composição default passou a usar `LegacyDashboardPreferences` com a factory Core.

No commit de origem Prism, a factory ainda não existia e o caso comparativo ficou ignorado. Após a integração seletiva Nexus, o símbolo foi disponibilizado, a abertura SQLite foi adaptada para a regra G9.3 e o caso comparativo foi executado contra a implementação central. O teste de baseline continua a confirmar o comportamento de `clients.connect`.

## Baseline observada

Em `clients.connect`, a fixture confirma:

- caminho igual a `app.config['CLIENTS_DB']`;
- `row_factory` igual a `sqlite3.Row`;
- `PRAGMA foreign_keys = 1`;
- `PRAGMA busy_timeout = 10000`;
- commit em saída normal do context manager;
- rollback quando uma exceção abandona o bloco;
- ligação fechada em saída normal.

O teste comparativo executado verifica também o fecho na saída excepcional, a restrição FK efetiva, igualdade de schema/marker artificial e persistência cruzada de commits/rollback entre as duas fábricas.

## Interpretação

Na fixture sintética, a factory Core e `clients.connect` coincidiram no caminho, row factory, PRAGMAs, schema, marker, commit, rollback e fecho. Isto demonstra compatibilidade do contrato de conexão e visibilidade do mesmo schema/dados sintéticos; **não demonstra independência física do armazenamento**.

## Testes finais integrados

Execução dirigida após integração em Python 3.12.14: **2/2 aprovados**, sem ignorados ou falhas. A suite central passou 887 executados, 870 aprovados, 17 ignorados e zero falhas/erros. Não houve ligação a serviços externos, CTs ou bases operacionais.
