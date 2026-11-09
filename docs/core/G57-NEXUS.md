# G57 Nexus — ligação SQLite para preferências

O store de preferências usa `flask_clients_connection_factory()` para abrir o
caminho `CLIENTS_DB` da configuração Flask a cada operação. A factory aplica
`sqlite3.Row`, `foreign_keys=ON` e `busy_timeout=10000`; o context manager faz
commit ao sair normalmente, rollback em exceção e fecha a ligação.

O commit Nexus usava URI SQLite `mode=rw`. Na integração central, o runner G9.3
recusou essa forma de URI. A adaptação Inter mantém a validação de que o caminho
é um ficheiro existente e abre o caminho absoluto resolvido com
`sqlite3.connect`. Esta alteração é específica da integração G57 e preserva a
compatibilidade com o runner, mas a sequência de verificação e abertura não é
atómica: existe uma janela teórica para substituição/remoção do ficheiro entre
`is_file()` e `connect()`. Não se afirma equivalência race-proof a `mode=rw`.

Configuração ausente, caminho inválido e falhas de abertura são sanitizados
como `RuntimeError("dashboard_preferences_unavailable")`. Construir o store
não abre ligações nem cria tabelas. A ligação continua a usar o mesmo ficheiro
físico e schema legado de `CLIENTS_DB`; não há DDL, migrações ou movimentação de
dados, nem independência física do armazenamento legacy.

Validação central com fixtures SQLite sintéticas: suite consolidada G9.3 com
887 executados, 870 aprovados, 17 ignorados e zero falhas/erros. Os ignorados
continuam pendentes: 10 Linux Engine/Filer e 7 Email legacy.
