# Atlas SQL Manager — Missão 3

## Baseline e estado

Distribuição independente `47flare-sql-manager-plugin` versão 0.3.0, Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1. Esta missão acrescenta operações backend para utilizadores SQL, privilégios por base e quotas de contagem.

Esta entrega acrescenta à base funcional um adaptador MariaDB desacoplado de Flask, gestão backend de utilizadores e privilégios, quotas e verificação read-only da infraestrutura DEV autorizada. Não ativa/configura o serviço real nem modifica Core/Plugin Manager.

## Resource Registry v1

O manifesto declara apenas o tipo comum `database`, com campos allowlisted `server_id`, `database_name`, `bytes_used` e `usage_measurable`. Não declara relações: a documentação atual não aprova uma relação SQL database ↔ server para este plugin; por isso o identificador do servidor é metadado, sem relação inferida. Utilizadores SQL não são recursos do Registry.

Cada pedido resolve `access_account_id` através de `context.services.client_context()` no backend. O plugin usa exclusivamente `context.resources`: `register` vincula conta, serviço `sql-manager.sql`, fornecedor ativo, referência externa e metadados; `discover` reconcilia registos visíveis com a lista autorizada do adaptador e muda ausências para `stale` com `expected_revision`; `get` revalida ID, conta, serviço, estado e permissão antes da eliminação; `invalidate` revoga o recurso após eliminação. Se DDL for concluído mas o Registry falhar, o pedido devolve resultado incerto e a listagem seguinte reconcilia; nunca repete DDL cegamente.

O host tem de aprovar separadamente, na fonte confiável, `resource_read_types=("database",)` para `sql-manager` e `port_keys=("sql-manager.sql",)`. O manifesto não autoaprova esse scope. A associação de serviço Core tem de estar ativa em cada conta. Não se lê a SQLite Core nem dados de outro plugin.

**Limite do contrato:** o Registry não devolve `external_ref` em `discover`, apenas no resultado do fornecedor em `register`; este plugin reconcilia usando os metadados declarados. O Registry é índice e histórico, não storage operacional do adaptador.

## Portas e adaptador MariaDB

`MariaDBAdapter` e `MariaDBTransport` não importam Flask. `PyMySQLTransport` abre uma ligação TCP por operação, com CA obrigatória, validação do certificado e verificação da identidade do host (`ssl_verify_cert` e `ssl_verify_identity`), timeouts de conexão/leitura/escrita e limite de concorrência. Não há fallback sem TLS. A interface `MariaDBTransport.open(config)` deixa espaço a um transporte futuro por túnel, sem implementar SSH.

O host injeta `MariaDBAdapterProvider` como porta aprovada. `for_account(account_id)` recebe a conta resolvida pelo Core e usa um resolver confiável para obter a configuração própria dessa conta. O resolver deve confirmar associação ativa conta/serviço/servidor e devolver prefixo SQL exclusivo da conta. O browser não escolhe host, porta, prefixo nem credenciais. A credencial na `MariaDBConfig` é de gestão, nunca uma sessão cliente; `root` é recusado, e password fica fora de `repr`. O limite de concorrência é partilhado por todos os pedidos/contas que usam o mesmo `server_id`. O pacote não cria nem provisiona credenciais.

Operações incluem `test_connection()` (`SELECT 1`), listagem/metadados filtrados por prefixo, criação e eliminação de bases com confirmação, gestão de utilizadores SQL, rotação de password e grants por base. O host injeta prefixos e host de utilizador confiáveis exclusivos por conta. A allowlist de privilégios está em `policy.py`; privilégios globais, `ALL PRIVILEGES` e `GRANT OPTION` não são permitidos. As rotinas verificam que as contas existentes não tenham privilégios globais ou grant-option e falham fechadas se detetarem permissões fora de política.

As quotas `max_databases` e `max_sql_users` são por serviço/conta via resolver confiável. Se não estiverem configuradas, a criação é recusada. Verificação e DDL decorrem sob `GET_LOCK` MariaDB com chave baseada em servidor/namespace. A quota de utilizadores conta prefixo e host permitidos. Não há quotas de armazenamento; `bytes_used` continua informativo.

As passwords de cliente podem ser geradas e devolvidas uma única vez como `show_once`; nunca são guardadas no Resource Registry nem incluídas na auditoria. Credenciais administrativas ficam na configuração confiável do host, separadas de passwords de utilizadores cliente e de qualquer futura sessão phpMyAdmin. O plugin não cria contas administrativas e recusa `root`. O perfil SQL concreto tem de ser revisto e provisionado pelo operador com capacidades mínimas para metadados e gestão apenas nos namespaces autorizados. Não foi aplicado nem assumido qualquer grant no CT247.

Os erros externos são convertidos em códigos estáveis e não incluem texto da exceção, host, password ou SQL. Os registos de auditoria contêm ação, resultado e ID opaco do recurso, nunca credenciais ou password.

### Configuração exigida pelo host

Para ativar `sql-manager.sql`, o host deve configurar o provider com CA confiável, identidade TLS correspondente ao SAN, credencial administrativa guardada no secret/config store aprovado, `server_id`, prefixos de base e utilizador exclusivos, `sql_user_host`, `max_databases`, `max_sql_users` e timeouts. O resolver `for_account(account_id)` deve confirmar o serviço ativo e devolver estes valores a partir de configuração confiável; nenhum deles vem do browser. Manter `resource_read_types=("database",)` e `port_keys=("sql-manager.sql",)` aprovados pelo host. O manifesto não aprova scopes nem relações.

## HTTP e autorização

As rotas estão registadas no Plugin Manager Core: leitura exige `sql-manager:view`, criação `sql-manager:manage` e eliminação `sql-manager:delete`. O Core reavalia sessão/conta/grant/deny e aplica o guard CSRF antes dos métodos mutáveis. Eliminar requer ID de recurso descoberto/autorizado e o utilizador repetir exatamente o nome da base. A porta ausente, conta sem contexto ou Registry sem scope falha fechada. O plugin não aceita `account_id` em JSON.

## Instalação de teste e validação

Dependências de teste aprovadas: `requirements-dev.txt`; dependência SQL opcional fixada em `requirements-sql-lab.txt` (`PyMySQL==1.2.3`). Neste runtime, `ensurepip` do Python empacotado falhou, pelo que o pip base geriu o interpretador isolado com `python -m pip --python .venv-sql-manager\Scripts\python.exe install -r requirements-dev.txt -r requirements-sql-lab.txt`.

Executar:

```powershell
.\.venv-sql-manager\Scripts\python.exe -m unittest discover -s tests -p 'test_sql_manager*.py' -v
```

A suite verifica Plugin Manager Core, políticas, autenticação, CSRF, ausência da porta/scope, ativação/desativação, IDs manipulados, isolamento de duas contas, reconciliação Registry, TLS, timeouts, gestão de utilizadores, política de grants e concorrência de quotas através de transporte sintético. Foram aprovados 29 testes; o teste de DDL real só é ignorado sem laboratório descartável configurado, nunca por dependência em falta.

O teste destrutivo de integração está em `tests/test_sql_manager_mariadb_lab.py`. Só aceita loopback, `SQL_MANAGER_LAB_ACK=discardable-loopback-only`, utilizador não-root, password e CA. Exercita criação/remoção de base/utilizador, grants e rotação; nunca apontar para CT247.

### Validação read-only DEV (CT247)

Foi consultado o procedimento SQL-eler em `AGENTS.md`: o piloto autoriza apenas `demo_47flare_15` e operações read-only com a conta delegada `sql_eler_demo15_ro`, TLS obrigatório. Do CT47000, `openssl s_client -starttls mysql` para `10.50.0.10:3306`, com a CA do piloto e `-verify_hostname 10.50.0.10 -verify_return_error`, estabeleceu TLS 1.3 (TLS_AES_256_GCM_SHA384), `Verification: OK`, `Verified peername: 10.50.0.10`. Uma tentativa separada com credenciais sintéticas inválidas foi recusada pelo MariaDB com código 1698, sem ecoar segredo. A credencial válida não estava disponível ao agente através de canal delegado seguro; autenticação válida, `SELECT 1`, descoberta autorizada e metadados reais permanecem pendentes. A operação exata necessária é o bootstrap único descrito em `AGENTS.md`: disponibilizar com permissões restritas no CT47000 a CA e a credencial read-only existente para uma conta temporária delegada, limitada a essa base. Não é necessário root nem nova conta/grant se a credencial existente for utilizável. Nenhuma query autenticada ou escrita foi efetuada na base DEV.

Para reconstruir a wheel offline com setuptools 84.2.1 e wheel 0.48.0 já disponíveis:

```powershell
$env:TEMP='C:\Users\Montas\Documents\ChatGPT\Codex\sql-manager-build-tmp'
$env:TMP=$env:TEMP
$env:SOURCE_DATE_EPOCH='1704067200'
python -m pip wheel --no-deps --no-build-isolation --wheel-dir C:\Users\Montas\Documents\ChatGPT\Codex\sql-manager-wheel .
```

O artefacto é mantido fora do Git. A wheel, mesmo instalada, não é confiável/ativa até aprovação host-owned no Plugin Manager.

## Limitações restantes

- Validação DEV autenticada e queries read-only pendentes do bootstrap seguro da credencial SQL-eler existente.
- Sem laboratório descartável acessível: operações reais de gestão de utilizadores, grants, quotas e DDL não foram exercitadas; os testes destas operações são sintéticos.
- Não há endpoint administrativo para configuração/teste de servidores; `test_connection()` está disponível no adaptador para uma porta/admin harness aprovado.
- Não há transporte SSH, resolução de host keys, nem configuração/armazenamento de segredos pelo plugin.
- Não há rotas HTTP/interface de utilizadores nesta fase; a camada backend/adapter está pronta para integração por porta aprovada.
- O perfil real de grants da conta administrativa ainda não foi provisionado ou exercitado num laboratório.
- Não existem limites de armazenamento impostos, integração phpMyAdmin ou interface completa.
- A relation database/server e qualquer scope fora de `database` continuam dependentes de contrato/aprovação explícita do Atlas.
- Commit `f45b8d4` publicado em `feature/sql-manager-plugin` após autenticação elevada pelo keyring. Sem force-push ou merge.
