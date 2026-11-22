# SQL Manager + phpMyAdmin — E2E de escrita no DEV

Data: 2026-11-22
Âmbito: Atlas DEV, contas sintéticas A/B e MariaDB/phpMyAdmin descartáveis no CT 47003.

## Runtime e compatibilidade

- Release Core: `atlas-signon-cookie-path-62f39e5-20261122T193227Z`.
- SQL Manager carregado: 0.7.13, commit `5209c3ce3bbf1b04fa94bc34b1908227ae4572e`.
- Wheel: SHA-256 `f99bc8574653c394655a9ccd1dd2153fc470c0b2ada826fb990e0add1e48285d`.
- phpMyAdmin: 5.2.3.
- Core health: HTTPS 200.
- Plugin Manager: sete plugins Desired=Applied=Active, uma composição, zero divergências.
- Core, Gateway host/proxy, broker, worker, MariaDB, PHP-FPM e Nginx estão ativos.

O alvo 0.7.11 foi ultrapassado pelas correções necessárias à integração. O runtime permanece em 0.7.13; não foi reinstalada uma versão anterior.

## Autorização e privilégios efetivos

O pacote sintético de escrita já aprovado foi encontrado ativo apenas nas contas sintéticas A/B. A escrita exige simultaneamente associação do serviço, contexto e propriedade do recurso, `sql-manager:view`, `sql-manager:sql-write`, e privilégio MariaDB efetivo. A autorização é revalidada no Gateway e o broker vincula cada lease à sessão e à base selecionada.

As leases `view` foram testadas em modo somente leitura: `SELECT` funciona e `CREATE TABLE` é recusado pelo MariaDB. As leases de escrita receberam exclusivamente, na base selecionada, `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP` e `INDEX`. A consulta sanitizada a `information_schema` confirmou oito privilégios de schema, `IS_GRANTABLE=NO`, zero privilégios globais além de `USAGE`, e zero privilégios de tabela ou coluna. Não foram concedidos `ALL PRIVILEGES`, `GRANT OPTION`, `FILE`, `PROCESS`, `SUPER` ou `CREATE USER`.

## Resultados E2E

Fluxo real autenticado, sem segunda password: Atlas → SQL Manager → Gateway → broker mTLS → SignonScript → phpMyAdmin.

| Verificação | Resultado |
| --- | --- |
| Lançamento, handoff, exchange e Signon | Aceites; phpMyAdmin abriu com sessão PHP funcional |
| `SELECT 1 AS ok, DATABASE() AS db` | Executado com sucesso |
| DDL/DML em bases próprias A e B | `CREATE TABLE`, índice, `INSERT`, `SELECT`, `UPDATE`, `DELETE` e `DROP` aprovados |
| A contra base de B e B contra base de A | `SELECT`, `INSERT` e `DROP` recusados pelo MariaDB; fixtures do proprietário preservadas |
| Outra base da mesma conta | A lease selecionada não conseguiu ler, escrever ou eliminar tabela da segunda base |
| Enumeração de bases na lease | Apenas a base selecionada e `information_schema` foram apresentadas |
| Modo de leitura | `SELECT` aprovado; criação de tabela recusada |
| Importação SQL | Upload pelo formulário phpMyAdmin HTTP 200; tabela e linha sintéticas verificadas |
| Exportação SQL | Download SQL HTTP 200; contém a tabela e o marcador importado |
| Limpeza da fixture import/export | Tabela removida; verificação posterior encontrou zero resíduos |
| CSRF e acesso anónimo | Escrita sem CSRF recusada HTTP 400; API SQL sem sessão recusada HTTP 401 |
| Isolamento da API e quotas | Recursos da outra conta não são visíveis; 4.ª base/utilizador recusado pelo limite configurado |

As listagens de `SHOW GRANTS` do phpMyAdmin truncam as células HTML, por isso a verificação dos privilégios efetivos foi feita com contagens agregadas em `information_schema` e tentativas negativas reais, sem guardar o conteúdo dos grants.

## Revogação, logout e expiração

- Revogação temporária do grant direto `sql-manager:sql-write` através da API oficial de automação DEV: HTTP 200.
- POST de lançamento de escrita já preparado e pedido subsequente da sessão write aberta: ambos recusados HTTP 403.
- Modo `view` continuou a permitir `SELECT` durante a revogação da escrita.
- O grant original foi reposto pela mesma API; novo lançamento write e `SELECT` passaram. O pacote e restantes permissões não foram alterados.
- Logout Atlas: HTTP 200; pedido seguinte usando a sessão phpMyAdmin antiga recusado HTTP 401.
- TTL configurado do lease: 600 s. Uma lease nova ficou sem tráfego durante 660 s; após expiração, o formulário SQL já não estava disponível.
- Verificação agregada, somente de leitura, do armazenamento privado do broker: 160 leases `revoked`, zero `active`/`pending`/`revoking`, zero expiradas utilizáveis e um registo histórico `failed` sem lease utilizável.
- O serviço `47flare-core-plugin-worker.service` está ativo. A tarefa `sql-manager:signon_lease_cleanup` está `scheduled`, intervalo 60 s, zero falhas; execução mais recente há 20 s na consulta final.

As novas requisições e leases deixam de ser autorizadas após revogação/expiração. Uma instrução SQL que já esteja em execução numa ligação MariaDB estabelecida não é interrompida de forma garantida; esta missão verificou bloqueio do pedido seguinte, não cancelamento de consultas em voo.

## Limpeza e preservação

As tabelas únicas criadas para SQL, importação e exportação foram eliminadas e verificadas. Esta execução não criou bases de dados nem utilizadores SQL; os recursos sintéticos A/B preexistentes e as quotas não foram removidos ou alterados. Não houve contacto com CT 247 nem alteração de dados reais ou configuração global MariaDB.

## Backup e rollback

Backup host-owned prévio à publicação e rollback preservado em:

`/opt/47flare-core-standalone/private-backups/sql-manager-0713-20261122T2025Z/`

O backup inclui o artefacto anterior, wheel instalada e configuração/estado necessários ao rollback; as bases MariaDB não foram copiadas. O checkpoint funcional anterior permanece em `checkpoint-sql-e2e-20261122T053220Z`. Não é necessário restaurar SQLite para reverter apenas uma distribuição.

## Testes e limitações

- 42 testes focados SQL Manager aprovados; `pip check` limpo.
- A suite ampla de Core não foi repetida nesta validação; a execução anterior tinha erros legados de fixtures e não foi declarada aprovada.
- Os testes funcionais deste relatório foram HTTP autenticado real contra DEV e SQL efetivo no CT 47003, não uma composição local.
- A validação não cobre clientes comerciais nem tráfego de produção.
- O phpMyAdmin só recebe os privilégios da lease selecionada. Não foram testados nem concedidos privilégios adicionais como views, triggers ou rotinas.
