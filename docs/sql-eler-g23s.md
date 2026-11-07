# SQL-Eler — contratos G23-S

## Componentes e fluxo

1. **Catálogo:** continua a ser `databases.py` do Core. `DatabaseCoreAuthorizationAdapter` lê `records()` e `client_rows()`; não cria catálogo nem migration própria.
2. **Autorização:** `DatabaseCoreAuthorizationAdapter.from_core()` liga explicitamente às APIs `clients.current_account_context(required=False)`, `clients.connect()` + `clients.user_module_allowed(..., "databases", "view")` e `databases.client_rows()`. Resolve o ID no catálogo interno, exige associação visível e escolhe alojamento apenas entre os IDs devolvidos pelo Core. O contexto transporta conta proprietária e conta de acesso/delegação separadamente.
3. **Serviço:** `DatabaseReadService` mantém as operações tipadas existentes. Pode receber um adapter sintético fixo ou um `adapter_factory(context)` de âmbito por pedido. O factory só é chamado depois da autorização. O serviço revalida depois da leitura e fecha adapters de âmbito por pedido antes de devolver resultados.
4. **Provider:** `SqlDatabaseProvider` tem modo `disabled` por defeito. A seleção é configuração backend explícita; o módulo não lê variáveis de ambiente. O modo MariaDB exige simultaneamente `mode="mariadb"`, `mariadb_enabled=True`, factory e credenciais/CA fornecidas pelo backend.
5. **Interface:** o browser existente continua laboratorial e usa o fake. Não há rota operacional nova, nem registo automático do blueprint.
6. **Auditoria:** `DatabaseReadService` emite eventos de sucesso, recusa, revogação e falha para um sink injetado. `CoreDatabaseReadAudit` escreve no `database_audit` já criado pelo Core, com ator, conta, alojamento, base, operação e resultado. O detalhe é um JSON fixo de contexto; não inclui SQL, parâmetros, linhas ou credenciais. Se o sink falhar, o serviço não devolve o resultado.

## Contexto autorizado

`CoreAuthorizedDatabase` é imutável e deriva exclusivamente de Core e catálogo: `actor_id`, `account_id` (proprietário), `hosting_id`, `resource_id` (ID interno), `access_client_id`, `delegated`, `server_id`, `sql_database` e indicador explícito Superadmin. A revalidação volta a resolver identidade, contexto, permissão `databases.view`, delegação e associação. Transferência, revogação, alteração de catálogo ou troca de contexto invalidam o valor. A conta de acesso nunca é tomada do browser.

O percurso de cliente/delegado está implementado com as funções atuais do Core. Superadmin fica fail-closed por omissão; se necessário, a futura rota terá de injetar um `superadmin_context_provider` backend que chame `clients.admin_required()` e produza contexto a partir do catálogo. Não aceitar callback originado no pedido.

## Provider MariaDB e configuração

`ProtectedCredentialsProvider` recebe mapas `server_id -> caminho` apenas de configuração backend e lê INI estrito `[client]` com `host`, `port`, `user`, `password`. O schema não pode vir do INI: deriva do registo interno autorizado. Ficheiros devem ser regulares, não symlinks e verificados pelo validador de permissões. Em POSIX, a verificação padrão exige proprietário igual ao UID do serviço e ausência de permissões group/world no ficheiro de credenciais; em Windows falha fechado sem verificador de ACL injetado. Credenciais são omitidas do `repr` e erros não mostram conteúdos.

`MariaDBAdapterFactory` passa ao conector TLS obrigatório com CA, validação de certificado e identidade, timeouts de ligação/leitura/escrita, `local_infile=False`, `autocommit=True` e cursor não-bufferizado. PyMySQL é importado apenas no primeiro uso do provider operacional explicitamente ativado. A chamada documentada aceita estes argumentos e `SSDictCursor`; a compatibilidade foi confirmada documentalmente, não por importação do driver nesta máquina. [Referência PyMySQL: Connection Object](https://pymysql.readthedocs.io/en/latest/modules/connections.html).

O adaptador MariaDB só tem métodos de listagem/descrição/leitura. As consultas são templates fixos, parâmetros são enviados pela API DB-API, e identificadores são validados antes de quoting. Paginação exige chave primária e ordena por todas as colunas da chave. Tabelas sem chave estável falham com erro controlado. Valores binários ou incompatíveis com JSON são recusados.

## Limites e falhas

Valores predefinidos: 200 tabelas, 200 linhas por pedido, 64 colunas de metadados, 20 colunas por página, 16 KiB por célula, 1 MiB por resposta, 1 MiB de metadados e timeouts de 3/5/5 segundos. O offset é limitado a 1.000.000. Resultados são consumidos por cursor não-bufferizado e limitados no servidor (`LIMIT`) antes da serialização. Erros do conector são normalizados; cursores e conexão fecham no fim do pedido.

## Permissões, migrations e ativação

O Core exige membership ativa, cliente ativo, permissão individual `databases.view` e, quando aplicável, concessão direta de delegação para o mesmo módulo. `databases.client_rows()` rejeita recursos com alojamentos sem proprietário conhecido, mistos, ocultos ou transferidos. O utilizador SQL deve ser provisionado separadamente com privilégios mínimos de leitura sobre uma única base; o código não cria contas nem grants.

Não há migration nova: a auditoria usa a tabela `database_audit` existente. Nenhuma rota real foi registada e nenhuma alteração foi feita a `auth.py`, `clients.py`, `databases.py` ou ao catálogo Core. Para ativação futura será necessária revisão separada do integrador, configuração protegida da CA/credenciais, conta SQL de leitura, testes de driver e aprovação explícita. As credenciais não ativam o provider por si sós.

## Fontes e compatibilidade com a central

- A interface laboratorial já existia no ponto de partida G21 (`50d2c6cf44520cf9efeb5663e9d3eb2f2f3bea53`); o histórico local também regista a introdução do browser em `08f777d`. Nesta missão não se importou uma árvore histórica.
- SHA-256 da interface preservada: `templates/lab_database_browser.html` = `3965c6c6856f46aceef7fbf07e2ed5186b3080c33c3ad77b015531c8c4acbe23`; `static/lab_database_browser.js` = `83e882d62c6f98fbb6386a895cfa2fb093caff0656cad852e1384da2b92b9aa1`. Ambos coincidem com os ficheiros correspondentes em `integration/bo-g4` no HEAD de referência consultado. O JS usa `textContent`, com testes sintéticos contra XSS; o template inclui PT/EN, tema claro/escuro e regras mobile.
- G19.4 identificou snapshots SQL com hashes iguais a componentes publicados, mas sem proveniência Git comprovada. O adaptador MariaDB e a fábrica desta entrega foram escritos nesta branch e testados por ligação injetada; não copiam os snapshots operacionais históricos. A UI antiga `static/sql_browser.js` referenciada pela matriz G19.4 não é utilizada.
- A conclusão G20 de compatibilidade Core foi fornecida no pedido; não foi encontrado um relatório G20 separado no checkout. O contrato foi também testado contra as APIs Core atuais e uma SQLite temporária.
- O serviço Core já existente na central não foi alterado. A única extensão nesta branch acrescenta factory por pedido, revalidação e auditoria; o restante Core fica fora do delta.

## Resultados de validação desta branch

- 75 testes direcionados: autorização Core por fixtures, contrato Core com SQLite temporária, serviço, provider, auditoria, adaptador MariaDB e browser/adapter laboratorial — todos aprovados.
- Runner oficial `dev/test.ps1`: 225 executados, 211 aprovados, 14 ignorados, zero falhas. Os 14 skips incluem sete testes Email deliberadamente desativados e sete casos do File Manager que exigem Linux.
- O runner oficial instalou-se numa `.venv` local a partir da wheelhouse autorizada, sem rede. Os testes passaram pelas guardas que bloqueiam sockets, subprocessos e SQLite fora do diretório sintético.
- Não foi executada automação real de browser nem compatibilidade Python 3.11: não existe browser automation configurado nesta worktree e só foi validado Python 3.12.14.

## O que não está disponível e riscos

- Nesta missão não se instala PyMySQL, não se contacta MariaDB e não se valida uma ligação ou grants reais.
- A compatibilidade da API PyMySQL é documental; não há teste com o pacote instalado nem servidor real. Os argumentos usados correspondem à API documentada de Connection Object, mas não se declara compatibilidade executada com uma versão concreta.
- Não há rota operacional nem Superadmin integrado por defeito; a configuração de autenticação continua no Core.
- A interface permanece apenas sintética. O provider MariaDB está implementado, mas desligado e sem configuração operacional; a factory não é chamada enquanto não houver ativação explícita no código backend.
- O comportamento de offset pode deslocar-se se os dados mudarem entre páginas; a ordenação por chave primária torna a leitura determinística dentro de cada pedido, mas não é snapshot transacional multi-pedido.
