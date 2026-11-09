# G56 Aegis — concorrência e revogação de preferências

## Âmbito

Este artefacto define testes sintéticos independentes para o store de preferências
do Dashboard e para o adapter Core. Não altera runtime, autenticação, migrations,
políticas ou a integração central. Os testes usam apenas uma SQLite descartável
criada em `TemporaryDirectory`; não usam serviços, contas, dados ou configurações
operacionais.

## Contrato exercitado

O teste importa a API acordada com Nexus:

- `core.contracts.DashboardPreferenceScope(principal, context_id, access_id)`;
- `core.contracts.DashboardPreferenceState(configured, pinned_paths)`;
- `core.legacy_modules.dashboard_preferences_store.SQLiteDashboardPreferencesStore(connection_factory)`;
- `core.legacy_modules.dashboard_preferences.LegacyDashboardPreferences(*, store=None)`.

O store expõe `available()`, `read(scope)` e
`update(scope, path, action, visible_paths, default_paths)`. O adapter recebe
`Identity` e o catálogo visível e deriva novamente o scope do contexto corrente
do utilizador antes de cada operação. A ligação SQLite é fornecida por uma
factory de context manager; o adapter não deve aceitar scope proveniente do
pedido HTTP.

O esquema é criado exclusivamente pelo teste e reproduz as duas tabelas já
existentes: marcador configurado com chave `(principal, context_id, access_id)`
e pins com chave `(principal, context_id, access_id, tool_path)`. O store não
deve criar nem migrar tabelas.

## Cenários

`tests/test_g56_preferences_concurrency.py` cobre:

1. Duas instâncias do store, cada uma com uma ligação SQLite própria, tentam
   afixar simultaneamente o mesmo caminho no mesmo scope. O resultado esperado
   é uma única preferência configurada e um único pin.
2. Uma falha sintética durante a inserção dos pins, depois de iniciado o update,
   deve fazer rollback do marcador e dos defaults; as duas tabelas permanecem
   sem registos para o scope.
3. Depois de uma leitura autenticada, a remoção sintética do contexto
   (representando revogação de membership/delegação) é observada na chamada
   seguinte. A leitura e a atualização são recusadas com 403 e o store não
   recebe a atualização.
4. Sem conta/contexto selecionado, a leitura é vazia; a atualização é recusada
   e não cria linhas.

## Validação e limites

Os quatro cenários foram executados na integração G56 com o store Nexus. A
primeira suite revelou uma expectativa errada no caso de revogação: o contrato
correto recusa a leitura com 403, em vez de devolver uma lista vazia. A
integração atualiza a expectativa e volta a executar a suite consolidada antes
do fecho. A execução inicial comprovou concorrência, rollback e ausência de
escritas sem contexto; o resultado final deve ser confirmado no relatório G56.

Não se afirma que a concorrência esteja demonstrada até os testes correrem
contra o store implementado por Nexus. O teste de revogação simula o boundary
Core/contexto através de dependências sintéticas; a integração central deverá
acrescentar ou executar um teste de rota real se o fluxo HTTP for afetado.
