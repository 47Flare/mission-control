# G55 Nexus — porta de preferências do Dashboard

## API

`DashboardPreferencesPort.read(identity, visible_tools)` devolve `DashboardPreferencesSnapshot(enabled, pinned_paths)`. `update(identity, path, action, visible_tools)` aceita apenas `pin`/`unpin` e devolve o novo snapshot. Path fora do catálogo atual produz `PermissionError`; ação inválida produz `ValueError`; storage indisponível produz `RuntimeError` na escrita. Leitura sem tabelas disponíveis devolve snapshot desativado e vazio.

## Adapter transicional

`LegacyDashboardPreferences`, em `core/legacy_modules/dashboard_preferences.py`, valida a identidade atual do Plugin Manager em cada chamada (autenticação, subject, role e account). Para clientes, um actor autenticado sem conta selecionada pode ler snapshot vazio, com disponibilidade refletida; sem contexto ativo, as mutações são recusadas. Com contexto selecionado, `clients.py` revalida membership/delegação ativa. O adapter delega scope e persistência ao `core.dashboard_preferences` existente, preservando principal admin isolado, principal de utilizador e chaves context/access, defaults, estado explicitamente vazio e pins guardados após revogação. Os caminhos atualizados têm de estar na lista `visible_tools` fornecida pelo host.

O módulo é transicional e ainda não está ligado ao shell/composition root. Não contém SQL próprio, cache, migrações, acesso a serviços ou handlers HTTP.

## Evidência e limites

`tests/test_dashboard_preferences_port.py` usa fixtures sintéticas para testar cliente direto, contexto delegado, leitura sem conta selecionada e escrita recusada nesse estado, separação de scope, revogação, identidade divergente, path arbitrário, separação admin e armazenamento indisponível. Testes G55 mais regressões de pins, G44, G46, G47, G52 e G53: 34/34 aprovados. Esta prova não estabelece OAuth Google, paridade operacional ou prontidão de publicação.
