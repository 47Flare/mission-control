# DEV Test Automation + SQL Manager E2E — 2026-11-22

## Resultado

A API oficial de automação DEV e a jornada real do SQL Manager/phpMyAdmin foram validadas no Atlas DEV, sem sessão Superadmin, cookies fabricados ou acesso ao CT 247.

## Encaminhamento Caddy e autenticação da API

O Caddy do CT 47001 mantém a política geral existente. O encaminhamento do `Authorization` está limitado ao prefixo `/internal/dev/test-automation/v1`; não foi criada uma exceção global para os pedidos do Core. A configuração passou `caddy validate`, foi recarregada sem reiniciar o serviço e o Caddy permaneceu ativo.

Testes HTTPS efetuados no endpoint oficial:

| Caso | Resultado |
| --- | ---: |
| Token de máquina válido | 200 |
| Token inválido | 401 |
| Token ausente | 401 |
| Token autenticado sem scope necessário | 403 |

A resposta 401 de transporte ficou distinta da recusa 403 da autorização de scopes. O `GET /catalog` não expõe credenciais. As policies continuam a limitar serviço, package e capacidades; o agente não tem `admin:*` nem acesso a contas não sintéticas.

Checkpoint privado da configuração Caddy atual, validada e sem reinício: `/var/backups/caddy/atlas-dev-test-automation-20261122T053259Z/Caddyfile` (SHA-256 `e96708f362ac07cda34545987fd22d14e0ffaf02b98ef036a074a6d9315652f6`). A cópia tem permissões restritas; o manifesto está junto do ficheiro.

## Provisionamento e login normal

A API de máquina provisionou uma conta/identidade de demonstração sintética, package, associação explícita ao serviço e grants mínimos. A identidade foi autenticada através do formulário normal de login do Atlas, com CSRF, hash de password e sessão normal do servidor. A API não emite sessões nem cookies.

Foi também criada a identidade sintética `SQL E2E Client` na conta sintética A e usada para a jornada SQL. O segredo permanece no cofre local fora do Git. A criação, acesso, revogação e auditoria foram exercitados sem credenciais em respostas ou logs.

## SQL Manager e phpMyAdmin

- Core ativo: `atlas-dev-test-agent-automation-832568a-20261122`.
- SQL Manager: 0.7.10, wheel SHA-256 `6bc1889b82b88ae962e69ab1721db07ca42ebc36fe801c7ba3cdd6c77694f9b9`.
- Correção: `fix/sql-manager-delete-error`, commit `c1c487c90465cf9c0bb060852904280e5bf43058`.
- Estado Plugin Manager: 7 plugins Desired=Applied ativo; composição `12bc0021b2124063b85ddfb4366a3c9f`.
- Core health HTTPS 200; Core, worker, Gateway host/proxy e broker em execução.

A correção 0.7.10 transforma uma `PermissionError` do Resource Registry ao consultar um recurso de outra conta em resposta 404 genérica. Antes, a exceção escapava do caminho de eliminação e era apresentada como 503. A alteração não concede acesso nem modifica o recurso de outra conta.

Resultados do fluxo autenticado real:

| Operação | Resultado observado |
| --- | --- |
| Home SQL Manager e listagens | HTTP 200 |
| Criar base e utilizador SQL sintéticos | HTTP 201 |
| Associar/revogar privilégios geridos | HTTP 200; concessão e revogação conferidas |
| Pedido de escrita sem CSRF | HTTP 400; nenhum recurso criado |
| Criar três bases e três utilizadores; tentar o quarto | três aceites; quarto recusado pela quota correspondente |
| Listagem da conta B durante os testes A | HTTP 200, zero bases visíveis |
| Alterar privilégios de recurso da outra conta | HTTP 404 |
| Eliminar recurso da conta A através da conta B | HTTP 404, sem mutação |
| Lançamento Gateway, handoff, SignonScript | HTTP 200 em cada etapa |
| phpMyAdmin | abriu sem segundo login |
| `SELECT 1 AS ok, DATABASE() AS db` | HTTP 200; resultado `1` e a base selecionada |
| `SHOW GRANTS` da lease phpMyAdmin | apenas privilégios de leitura autorizados |
| `CREATE TABLE` sob lease `view` | recusado pelo MariaDB (#1142) |
| Pedido Gateway após revogar `sql-manager:view` | HTTP 403; grant restaurado depois do teste |
| Logout/revogação de lease | endpoint HTTP 200 |

O contrato de abertura do phpMyAdmin associa a lease à capability `sql-manager:view`, por isso o utilizador temporário recebe apenas `SELECT`/`SHOW VIEW`. As mutações autorizadas de gestão — bases, utilizadores e grants — foram testadas pela interface/API do SQL Manager. Escrita arbitrária de SQL no phpMyAdmin não é concedida por `view` e permaneceu corretamente bloqueada.

## Limpeza e estado final

- Contas A e B: zero bases e zero utilizadores SQL apresentados pelo SQL Manager.
- As bases/utilizadores temporários de quota foram eliminados pelo fluxo autenticado do plugin.
- A base antiga de demonstração, que tinha zero tabelas e zero sessões, e o seu utilizador sintético sem privilégios globais foram removidos no MariaDB descartável CT 47003 depois de concluírem os testes.
- Grants remanescentes ligados a uma base sintética já apagada foram revogados apenas nesse scope. O inventário final do laboratório não mostrou bases ou utilizadores dos prefixos de teste.
- SQLite do SQL Manager: `integrity_check=ok`.
- Leases: 44 `revoked`, zero `active`/`pending`/`revoking`; um registo `failed` histórico. No código, o estado `failed` só é gravado após a revogação do utilizador temporário ter sido confirmada; não representa uma lease utilizável.
- Não foram alterados MariaDB do CT 247, Stalwart, serviços de clientes nem dados comerciais.

## Testes e compatibilidade

- Core DEV Test Automation: 4 testes aprovados, incluindo autenticação da máquina, limites sintéticos e login normal.
- SQL Manager: 41 testes focados aprovados; 4 testes de integração específicos ficaram ignorados por ausência do backend opcional local.
- Regressão 0.7.10 para `PermissionError` em recurso de outra conta: aprovada.
- Teste E2E real no DEV: criação/limites/isolamento, CSRF, Gateway, mTLS, broker, SignonScript, SELECT, recusa de escrita, revogação e limpeza.
- Health/Core e composição final confirmados depois do restart.

## Checkpoint e rollback

Checkpoint funcional completo, criado após a validação e sem alterar o runtime:

`/opt/47flare-core-standalone/private-backups/checkpoint-sql-e2e-20261122T053220Z`

Inclui release Core, wheel 0.7.10, 12 snapshots SQLite consistentes, cinco ficheiros de configuração privados e instruções `ROLLBACK.txt`; não inclui dados MariaDB. A integridade SQLite foi verificada durante a cópia. Para voltar ao estado funcional, repor a wheel preservada pelo procedimento host-owned e reiniciar apenas `47flare-core-standalone.service`; não restaurar SQLite sobre escritas posteriores sem reconciliação.

## Git e pendências

A branch SQL local contém três commits de correção, culminando em `c1c487c`; o checkpoint Git local é `atlas-sql-manager-e2e-verified-20261122`. O relatório foi registado no branch Core no commit `43dc3361e060001c2a1831edd4bd569891629a13`. O helper Git local do Windows falhou ao iniciar (`NtCreateDirectoryObject ... 0xC0000022`); depois, o conector GitHub autenticado publicou a correção SQL como commit remoto `41c30ff7464507e29bc7d710db2bb50b9cf9c98d` na branch `fix/sql-manager-delete-error`, por avanço normal sem force-push ou merge. O commit remoto tem o mesmo conteúdo funcional da correção local `c1c487c`, mas SHA diferente por ter sido criado sobre o HEAD remoto. O checkpoint local e o checkpoint privado DEV permanecem disponíveis.

