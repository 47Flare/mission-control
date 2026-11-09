# G57 Nexus — ligação SQLite para preferências

O store de preferências usa `flask_clients_connection_factory()` para abrir o
caminho `CLIENTS_DB` da configuração Flask a cada operação. A factory aplica
`sqlite3.Row`, `foreign_keys=ON` e `busy_timeout=10000`, e envolve a ligação num
context manager que confirma a transação ao sair normalmente, reverte-a em caso
de exceção e fecha sempre a ligação.

A abertura usa o modo SQLite `rw` e exige um ficheiro existente. Configuração
ausente, caminho inválido e falhas de abertura são expostos como
`RuntimeError("dashboard_preferences_unavailable")`, sem revelar o caminho.
Construir o store não abre ligações nem cria tabelas. O comportamento continua
a usar o mesmo ficheiro físico e schema legado indicado por `CLIENTS_DB`; esta
alteração extrai a política de ligação e não cria independência física do
armazenamento legado. Não há DDL, migrações ou movimentação de dados.

Verificação local com fixtures SQLite sintéticas: testes da factory, store,
porta e pins do Dashboard.
