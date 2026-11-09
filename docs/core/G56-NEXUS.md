# G56 Nexus — store de preferências do Dashboard

## API

`DashboardPreferenceScope(principal, context_id, access_id)` é a chave sempre derivada pelo host. `DashboardPreferenceState(configured, pinned_paths)` preserva a diferença entre defaults ainda não configurados e uma lista explicitamente vazia. `DashboardPreferencesStore` expõe `available()`, `read(scope)` (`None` quando o schema não existe) e `update(scope, path, action, visible_paths, default_paths)`.

`SQLiteDashboardPreferencesStore(connection_factory)` é a implementação transicional substituível. A factory devolve um context manager de conexão. `update` aceita apenas `pin`/`unpin` e paths visíveis; usa `BEGIN IMMEDIATE`, cria o marcador configurado e aplica os defaults até quatro na primeira alteração. Ações inválidas lançam `ValueError`, paths não visíveis `PermissionError` e schema ausente `RuntimeError('dashboard_preferences_unavailable')`.

## Compatibilidade e segurança

`core/dashboard_preferences.py` conserva `enabled`, `read_pins` e `update_pin` como fachada compatível; o SQL reside exclusivamente no store. `LegacyDashboardPreferences(store=...)` injeta o store substituível sem usar a fachada; compara a identidade atual do Plugin Manager e deriva principal/contexto/acesso de `clients.py` em cada operação. Contexto direto e delegado permanecem separados. Sem seleção, uma identidade client autenticada pode ler vazio, mas não escrever.

O store usa apenas as tabelas já existentes `dashboard_pin_preferences` e `dashboard_pins`. Não cria schema, não executa migrations e não mantém cache.

## Evidência e limites

`tests/test_dashboard_preferences_store.py` exercita SQLite sintética sem schema, defaults, estado vazio, pin/unpin, visibilidade, isolamento de scope e concorrência. `tests/test_dashboard_preferences_port.py` exercita injection, identidade, contexto direto/delegado, revogação e ausência de seleção. A fachada e regressões de pins foram executadas separadamente.

Na execução combinada G44/G46/G47/G55, os outros testes passaram; um teste G46 falhou porque ainda substitui os helpers da fachada `core.dashboard_preferences`, que deixaram de ser o ponto de consumo do shell depois da integração do port. O teste de integração deve ser atualizado para injetar/substituir `DashboardPreferencesPort`; a implementação do store não foi alterada para satisfazer esse mock legado.
