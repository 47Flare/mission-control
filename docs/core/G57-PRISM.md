# G57 Prism — Connection factory das preferências

## Proveniência

- Base G56 confirmada: `642c2649ff36954d08b04645a34697b77b66c29c`.
- Branch: `feature/g57-preferences-comparison`.
- Artefactos: `tests/test_g57_preferences_connection_parity.py`, `G57-preferences-connection-parity.json`.
- Os testes usam apenas o `CLIENTS_DB` descartável criado pela fixture `test_panel`, com uma tabela e linhas artificiais próprias.

## Resultado do preflight da API

O contrato indicado pelo Nexus é `flask_clients_connection_factory()` em `core.legacy_modules.dashboard_preferences_store`, como context manager de zero argumentos. Essa função **não existe no snapshot congelado G57**. O módulo observado contém `clients_connection_factory()`, que devolve o context manager `clients.connect()`, e `SQLiteDashboardPreferencesStore`. A composição central deste snapshot constrói o store com `clients.connect`.

Por isso, o teste comparativo foi escrito para executar após a integração Nexus e fica explicitamente ignorado enquanto o símbolo proposto não estiver presente. Não importei código de outra branch nem alterei a API. O teste de baseline `clients.connect` executa já.

## Baseline observada

Em `clients.connect`, a fixture confirma:

- caminho igual a `app.config['CLIENTS_DB']`;
- `row_factory` igual a `sqlite3.Row`;
- `PRAGMA foreign_keys = 1`;
- `PRAGMA busy_timeout = 10000`;
- commit em saída normal do context manager;
- rollback quando uma exceção abandona o bloco;
- ligação fechada em saída normal.

O teste futuro verifica também o fecho na saída excepcional, a restrição FK efetiva, igualdade de schema/marker artificial e persistência cruzada de commits/rollback entre as duas fábricas.

## Interpretação

Não foi possível concluir se a factory Core proposta coincide com `clients.connect`, porque não estava disponível na base executada. Mesmo quando o teste ficar verde, as duas factories apontarem para o mesmo `CLIENTS_DB` demonstrará compatibilidade do contrato de conexão e visibilidade do mesmo schema/dados sintéticos; **não demonstrará independência física do armazenamento**.

## Testes

Execução dirigida em Python 3.12.14: 2 casos contabilizados, 1 aprovado, 1 ignorado, 0 falhados. O caso ignorado é a comparação Core pendente da integração Nexus. Não foi executada a suite completa. Não houve ligação a serviços externos, CTs ou bases operacionais.
