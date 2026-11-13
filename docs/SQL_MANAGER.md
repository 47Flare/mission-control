# Atlas SQL Manager — Missão 2

## Baseline e estado

Distribuição independente `47flare-sql-manager-plugin`, Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1, baseada na snapshot local `feature/atlas-resource-registry` em `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`. A autenticação GitHub disponível está inválida (`gh auth status`: token da conta 47Flare inválido); não foi repetido o fetch nem feita publicação.

Esta entrega implementa a base de gestão de bases de dados, adaptador MariaDB desacoplado de Flask, ligação TCP com TLS obrigatório e testes Core/Registry. Não ativa servidores reais nem modifica Core/Plugin Manager.

## Resource Registry v1

O manifesto declara apenas o tipo comum `database`, com campos allowlisted `server_id`, `database_name`, `bytes_used` e `usage_measurable`. Não declara relações: a documentação atual não aprova uma relação SQL database ↔ server para este plugin; por isso o identificador do servidor é metadado, sem relação inferida. Não há tipo de utilizador SQL nesta fase.

Cada pedido resolve `access_account_id` através de `context.services.client_context()` no backend. O plugin usa exclusivamente `context.resources`: `register` vincula conta, serviço `sql-manager.sql`, fornecedor ativo, referência externa e metadados; `discover` reconcilia registos visíveis com a lista autorizada do adaptador e muda ausências para `stale` com `expected_revision`; `get` revalida ID, conta, serviço, estado e permissão antes da eliminação; `invalidate` revoga o recurso após eliminação. Se DDL for concluído mas o Registry falhar, o pedido devolve resultado incerto e a listagem seguinte reconcilia; nunca repete DDL cegamente.

O host tem de aprovar separadamente, na fonte confiável, `resource_read_types=("database",)` para `sql-manager` e `port_keys=("sql-manager.sql",)`. O manifesto não autoaprova esse scope. A associação de serviço Core tem de estar ativa em cada conta. Não se lê a SQLite Core nem dados de outro plugin.

**Limite do contrato:** o Registry não devolve `external_ref` em `discover`, apenas no resultado do fornecedor em `register`; este plugin reconcilia usando os metadados declarados. O Registry é índice e histórico, não storage operacional do adaptador.

## Portas e adaptador MariaDB

`MariaDBAdapter` e `MariaDBTransport` não importam Flask. `PyMySQLTransport` abre uma ligação TCP por operação, com CA obrigatória, validação do certificado e verificação da identidade do host (`ssl_verify_cert` e `ssl_verify_identity`), timeouts de conexão/leitura/escrita e limite de concorrência. Não há fallback sem TLS. A interface `MariaDBTransport.open(config)` deixa espaço a um transporte futuro por túnel, sem implementar SSH.

O host injeta `MariaDBAdapterProvider` como porta aprovada. `for_account(account_id)` recebe a conta resolvida pelo Core e usa um resolver confiável para obter a configuração própria dessa conta. O resolver deve confirmar associação ativa conta/serviço/servidor e devolver prefixo SQL exclusivo da conta. O browser não escolhe host, porta, prefixo nem credenciais. A credencial na `MariaDBConfig` é de gestão, nunca uma sessão cliente; `root` é recusado, e password fica fora de `repr`. O limite de concorrência é partilhado por todos os pedidos/contas que usam o mesmo `server_id`. O pacote não cria nem provisiona credenciais.

Operações: `test_connection()` (`SELECT 1`), listagem filtrada por prefixo, metadados em `information_schema`, `CREATE DATABASE` e `DROP DATABASE` com nome validado, namespace permitido, proteção de bases configuradas e confirmação exata. O armazenamento medido é informativo. A conta SQL de gestão tem de ser provisionada pelo operador com privilégios mínimos limitados ao namespace da conta. Não há garantias de quota MariaDB nesta versão.

Os erros externos são convertidos em códigos estáveis e não incluem texto da exceção, host, password ou SQL. Os registos de auditoria contêm ação, resultado e ID opaco do recurso, nunca credenciais ou password.

## HTTP e autorização

As rotas estão registadas no Plugin Manager Core: leitura exige `sql-manager:view`, criação `sql-manager:manage` e eliminação `sql-manager:delete`. O Core reavalia sessão/conta/grant/deny e aplica o guard CSRF antes dos métodos mutáveis. Eliminar requer ID de recurso descoberto/autorizado e o utilizador repetir exatamente o nome da base. A porta ausente, conta sem contexto ou Registry sem scope falha fechada. O plugin não aceita `account_id` em JSON.

## Instalação de teste e validação

Dependências de teste aprovadas: `requirements-dev.txt`; dependência SQL opcional fixada em `requirements-sql-lab.txt` (`PyMySQL==1.2.3`). Neste runtime, `ensurepip` do Python empacotado falhou, pelo que o pip base geriu o interpretador isolado com `python -m pip --python .venv-sql-manager\Scripts\python.exe install -r requirements-dev.txt -r requirements-sql-lab.txt`.

Executar:

```powershell
.\.venv-sql-manager\Scripts\python.exe -m unittest discover -s tests -p 'test_sql_manager*.py' -v
```

A suite verifica o Plugin Manager Core, políticas, autenticação, CSRF, ausência da porta/scope, ativação/desativação, IDs manipulados, isolamento de duas contas, reconciliação Registry, TLS, timeouts, erros sanitizados e operações através de um transporte sintético. No estado desta entrega, 20 testes passam. O único teste ignorado exige um laboratório descartável explícito; não é ignorado por falta de dependência.

O teste real destrutivo está em `tests/test_sql_manager_mariadb_lab.py`. Só aceita `localhost`, `127.0.0.1` ou `::1`, `SQL_MANAGER_LAB_ACK=discardable-loopback-only`, utilizador não-root, password e CA por variáveis de ambiente. Cria um nome aleatório `codex_lab_*`, verifica lista/metadados e elimina-o em `finally`. Nunca apontar esse teste a CT 247. Nesta máquina não foram encontrados executáveis Docker/Podman/MariaDB, não há credenciais TLS para laboratório, o Service Control Manager recusou acesso e `wsl.exe --list --quiet` devolveu `Wsl/E_ACCESSDENIED`; logo as operações reais MariaDB permanecem por executar.

Para reconstruir a wheel offline com setuptools 84.2.1 e wheel 0.48.0 já disponíveis:

```powershell
$env:TEMP='C:\Users\Montas\Documents\ChatGPT\Codex\sql-manager-build-tmp'
$env:TMP=$env:TEMP
$env:SOURCE_DATE_EPOCH='1704067200'
python -m pip wheel --no-deps --no-build-isolation --wheel-dir C:\Users\Montas\Documents\ChatGPT\Codex\sql-manager-wheel .
```

O artefacto é mantido fora do Git. A wheel, mesmo instalada, não é confiável/ativa até aprovação host-owned no Plugin Manager.

## Limitações restantes

- Sem laboratório MariaDB descartável acessível nesta máquina: TLS/certificado e DDL ainda não foram verificados contra servidor real.
- Não há endpoint administrativo para configuração/teste de servidores; `test_connection()` está disponível no adaptador para uma porta/admin harness aprovado.
- Não há transporte SSH, resolução de host keys, nem configuração/armazenamento de segredos pelo plugin.
- Não existem quotas, utilizadores SQL, privilégios por base, credenciais cliente, integração phpMyAdmin ou interface responsiva completa.
- A relation database/server e qualquer scope fora de `database` continuam dependentes de contrato/aprovação explícita do Atlas.
- `gh auth status` devolveu token inválido para a conta GitHub 47Flare; esta branch não foi publicada.
