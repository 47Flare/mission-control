# G57 Aegis — segurança da ligação SQLite de preferências

## Âmbito

Esta entrega acrescenta exclusivamente testes sintéticos e esta nota de revisão.
Não altera código de runtime, autenticação, composição, políticas ou ficheiros de
outros agentes. A única base de dados utilizada é criada em `TemporaryDirectory`
durante os testes.

## Contrato da factory

Os testes usam `core.legacy_modules.dashboard_preferences_store.flask_clients_connection_factory()`
como context manager zero-argumentos. A factory lê `current_app.config['CLIENTS_DB']`
e exige um caminho existente, válido e que identifique um ficheiro SQLite.
Configuração ausente, vazia, de tipo inválido, inexistente, diretório ou impossível
de abrir deve falhar de modo sanitizado com
`RuntimeError('dashboard_preferences_unavailable')`, sem expor o caminho interno
nem criar um ficheiro.

A ligação aplica `sqlite3.Row`, `foreign_keys=ON` e `busy_timeout=10000`. O corpo
do context manager executa dentro da transação da ligação: conclusão normal faz
commit; exceção faz rollback; a ligação fecha em ambos os casos.

Na integração central, o runner G9.3 recusou a URI SQLite `mode=rw` da origem
Nexus. O Inter adaptou a abertura para caminho absoluto depois de `Path.is_file()`.
Os testes provam falha de configuração inexistente no caso normal, mas não
eliminam a janela teórica entre a verificação do ficheiro e a abertura; esta
adaptação não é race-proof equivalente a `mode=rw`.

## Casos de teste

`tests/test_g57_preferences_connection_safety.py` verifica:

1. Configuração `CLIENTS_DB` ausente/inválida falha fechada; caminho inexistente
   continua inexistente e um diretório não é tratado como base.
2. A construção de `SQLiteDashboardPreferencesStore` não abre ligação; abrir a
   factory sobre um ficheiro sintético vazio não cria tabelas nem executa
   inicialização de esquema.
3. Uma exceção levantada pelo caller depois de uma escrita sintética provoca
   rollback; a conexão capturada já está fechada ao sair do context manager.

## Validação e limites

Os três testes foram executados contra a implementação Nexus ainda não
commitada, usando a venv já existente de Inter e ficheiros SQLite criados em
`TemporaryDirectory` dentro desta worktree: **3 aprovados, 0 falhados**. A
execução inicial falhou por restrição do diretório temporário predefinido; ao
redirecionar `TEMP`/`TMP` para esta worktree, a suite dirigida passou. Não se
alterou qualquer ficheiro da worktree Nexus. A integração deverá repetir os
testes contra o commit Nexus integrado. A factory nunca foi apontada a uma base
operacional.
