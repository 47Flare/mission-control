# SQL Manager — integração phpMyAdmin Signon

## SQL Manager 0.7.13 — janela temporal dos claims

Na descoberta de identidades SQL, o broker calcula a validade curta dos claims do Gateway depois de completar a redenção mTLS. O Core inicia essa janela no momento da redenção; medir antes da chamada de rede podia classificar claims recém-emitidos como demasiado distantes no futuro quando havia latência. A validação continua a exigir claims ainda válidos e com validade máxima de cinco segundos.

## Versão 0.7.11 — modo de escrita explicitamente autorizado

O modo de leitura continua a usar `sql-manager.database` e concede somente `SELECT`/`SHOW VIEW`, limitados aos grants SQL efetivos do principal escolhido. O modo de escrita é uma ação separada, sem parâmetro de elevação no browser, e exige `sql-manager:sql-write` **e** `sql-manager:view`, serviço ativo, sessão/conta válidas, recurso `database` ativo e pertença à mesma conta. O host deve publicar Gateway Authorization v1.2 com target/path próprio para `sql-manager.database.write` e `required_permissions: ["sql-manager:view"]`; sem esse target o botão de escrita fica oculto e o Gateway continua a recusar acesso.

O lease de escrita fica associado a sujeito, conta, sessão Gateway, recurso, serviço, servidor e uma única base. O broker cruza os grants atuais do principal SQL selecionado com a allowlist `SELECT`, `SHOW VIEW`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `INDEX`; privilégios de gestão de utilizadores, globais, rotinas, triggers, `FILE` e `GRANT OPTION` são excluídos. A revogação bloqueia primeiro o principal temporário, termina apenas conexões desse principal e remove a conta. Se MariaDB não suportar `ACCOUNT LOCK`, a revogação falha fechada e permanece retryable. Uma consulta já em execução pode concluir; não há promessa de rollback/cancelamento automático.

## Missão atual — Gateway SQL Signon v1.1.0 (18-11-2026)

### Arquitetura implementada até ao plugin 0.7.4

Atualizações de 20-11/21-11-2026: `POST /v1/leases/cleanup` é exclusivo de certificado Core, valida `limit` como inteiro de 1 a 1000 e mantém leases com falha disponíveis para retry. O `GatewayReceiptClient` recebe apenas a origem HTTPS do Core; rejeita caminhos não-raiz para impedir duplicação do endpoint. O parser aceita a forma normativa e a forma atual emitida pelo Core com a tripla adicional fixa (`broker_id`, `gateway_id`, `target_id`), validando broker e target. A versão 0.7.3 acrescenta diagnóstico interno por etapas (`gateway_redemption`, `claims_validation`, Resource Registry e SQL provider) com códigos allowlisted, sem receipts, fingerprints, IDs nem exceções brutas.

### Correções 0.7.4 — sessão Signon e principals reservados

O SignonScript é executado dentro de uma requisição que pode já ter a sessão phpMyAdmin aberta. A versão 0.7.4 guarda o nome, ID e parâmetros da sessão PMA, fecha-a apenas durante a leitura da sessão Atlas, seleciona explicitamente o ID do cookie `AtlasPmaSignon`, copia credenciais/expiração para memória local e restaura a sessão PMA antes de devolver as credenciais ao phpMyAdmin. Cookie ausente, inválido, sessão expirada ou falha de restauração resultam em credenciais vazias; a revogação da lease expirada continua a passar pelo broker.

O prefixo de conta seguido de `pma` é agora namespace reservado do broker. Principals nesse namespace não aparecem no seletor nem contam para a quota de utilizadores; a API impede criá-los, editá-los, consultar os seus privilégios como utilizadores normais ou escolhê-los como origem de outra lease. O broker continua a revogar leases pelo seu identificador e o SQL Manager não aceita IDs arbitrários para limpeza.

Regressão HTTP PHP: `tests/test_php_signon_http.py` inicia o servidor PHP embutido numa pasta de sessões descartável, cria cookies/session stores sintéticos e executa o getter com uma sessão `phpMyAdmin` ativa. Verifica credenciais sem as devolver na resposta HTTP, preservação do ID/nome/dados da sessão PMA e falha fechada após expiração. Executar com `PHP_BINARY=<caminho para php.exe>`, por exemplo `python -m unittest tests.test_php_signon_http -v`. Os testes Python do broker cobrem conta cruzada, seleção de principal temporário, revogação e limpeza; os testes MariaDB exercitam reserva de namespace, listagem e quota usando o transporte sintético.

Validação 0.7.4 (21-11-2026): 39 testes focados aprovados localmente, incluindo 3 testes HTTP PHP em PHP 8.2.36 e suites broker/MariaDB; o Atlas confirmou separadamente 3/3 testes HTTP PHP sintéticos no CT 47003, sem alterar serviços ou dados. O resolver oficial do Plugin Manager aceitou a distribuição instalada, validou manifesto/entry point, rota ativa sem provider (falha fechada) e rota ausente após desativação. A wheel foi construída com setuptools 84.2.1 e wheel 0.48.0, guardada em `devdata/sql-manager-wheel-final/47flare_sql_manager_plugin-0.7.4-py3-none-any.whl`, SHA-256 `576a5da2c34bfe1c2394a929f178db00196a0202fe7d760b089dea70492709cd`. Não houve instalação no DEV nem operações SQL reais nesta revisão.

### Correção 0.7.5 — grants dos principals Signon

A regressão observada após 0.7.4 ocorria porque o broker chamava o método de gestão de utilizadores comum para conceder privilégios ao principal temporário; a validação de cliente reservada corretamente recusava esse namespace. O broker agora exige `set_signon_database_privileges` e falha fechadamente se o provider não expuser esse método. O adaptador MariaDB aceita nele apenas usernames com o formato reservado exato `{sql_user_prefix}pma` + 20 hexadecimais e privilégios `SELECT`/`SHOW VIEW`; o método público de gestão continua a rejeitar esses utilizadores. A verificação completa de privilégios globais, grants fora da base, `GRANT OPTION` e pertença da base continua ativa antes da atribuição.

O teste integrado `SignonBrokerMariaDBAdapterIntegrationTests` executa o `CredentialBroker` contra a classe real `MariaDBAdapter` e um transporte SQL descartável em memória: cria o principal, aplica somente `SELECT`, confirma que não aparece na listagem do cliente e revoga/remover a lease. Não contacta um servidor MariaDB real.

O contrato normativo utilizado é `docs/core/APPLICATION_GATEWAY_SQL_SIGNON_V1_1.md`, da release Atlas `atlas-gateway-signon-60c6a10` / commit `60c6a1073d833ff84b931bf03d87485671b762dc`. Mantém Plugin Contract 1.0, Core API 1.1.0 e Resource Registry v1. Não se importa código privado do Core nem se acede às suas bases internas.

O fluxo usa o `SignonScript` oficial do phpMyAdmin 5.2.3. O Gateway valida a sessão Atlas, conta, serviço, permissão e resource em cada pedido e entrega ao upstream um recibo interno de utilização única. O script PHP chama o broker com mTLS; o broker troca o recibo no endpoint mTLS oficial `/application-gateway/v1/receipts/redeem`. Não há credenciais em URL, HTML, JavaScript, cookie legível pelo browser, Resource Registry ou auditoria. A password temporária existe apenas na resposta mTLS para o processo PHP e na sessão PHP privada.

O broker implementado em `flare_sql_manager/signon_broker.py` valida os claims normativos (sem exigir `broker_id`/`target_id` não presentes no body v1.1), revalida o resource por callback host-owned, resolve o servidor por configuração confiável e reconsulta privilégios do utilizador SQL selecionado. Cria um principal aleatório `REQUIRE SSL`, limitado ao host do phpMyAdmin; aplica apenas `SELECT`/`SHOW VIEW`, a interseção dos privilégios atuais do principal com `sql-manager:view`. Nunca propaga privilégios globais, `GRANT OPTION`, DDL ou DML.

`SQLiteLeaseStorage` guarda no Plugin Storage apenas metadados de limpeza: lease, sessão Gateway opaca, conta, resource, serviço, servidor, base, username temporário, host, expiração e estado. Não grava password nem identidade SQL original. `broker_http.py` oferece endpoints mTLS separados por fingerprint para phpMyAdmin (`principals`, `credentials`, `lease revoke`) e Core (`session revoke`, `lease cleanup`); respostas são `no-store` e erros sanitizados. A limpeza HTTP é Core-only, limita `limit` a inteiro entre 1 e 1000 e mantém falhas por lease em estado retryable. A configuração TLS do listener exige certificado cliente; o servidor host tem de expor ao WSGI uma função confiável que leia o certificado da ligação TLS efetiva, nunca um header HTTP.

A revogação síncrona pelo Gateway marca lease `revoking`, termina sessões MariaDB do principal temporário e executa `DROP USER`; falha responde 503 para o Gateway bloquear o pedido e repetir pela outbox. O worker periódico é apenas recuperação para leases expirados. Uma query já encaminhada pode terminar antes do `KILL CONNECTION`; não se promete interromper uma operação que o servidor já executa.

### Interface do SQL Manager

O botão **Abrir phpMyAdmin** é apresentado apenas para cliente autenticado, resource ativo e pertencente à conta atual, provider que confirme target Gateway pronto e utilizador SQL com privilégio efetivo de leitura na base. O formulário faz POST ao launch oficial com CSRF Core, conta selecionada e ID opaco do resource. A ausência do provider mantém o plugin utilizável e esconde o botão.

### Configuração que o host Atlas ainda tem de fornecer

O plugin não cria serviços, certificados, servidores, tabelas de configuração ou listeners. Antes da ativação do target são necessários:

1. Aprovar `broker_id=sql-manager-broker` no target `sql-manager.database`, com `plugin_id=sql-manager`, `service_key=sql-manager.sql`, `permission=sql-manager:view` e `resource_type=database`, de acordo com o contrato.
2. Aprovar um adaptador host-side `broker_lease_revoker` que chama `BrokerRevokerClient` e só confirma sucesso depois de `DROP USER`/terminação das conexões. Integrá-lo no lifecycle e na outbox do Gateway.
3. Executar o broker como serviço privado supervisionado, fora do processo do Core, com listener TLS 1.2+, `CERT_REQUIRED`, bind privado, fingerprints distintos para Core e phpMyAdmin, timeouts e sem reverse proxy público. O composition adapter instancia `CredentialBroker` com `receipt_redeemer=GatewayReceiptClient`, `database_resolver(account_id, resource_id, service_id)`, `sql_provider.for_server(account_id, server_id)`, `SQLiteLeaseStorage(plugin_storage)`, auditoria sanitizada, `phpmyadmin_host` e TTL até 900 segundos.
4. Implementar `database_resolver` usando Resource Registry aprovado, validando account, provider SQL Manager, service ID ativo, resource type/status/revision e `server_id` + nome físico obtidos da configuração confiável. Esse adaptador ainda não está disponível ao processo broker no contrato atual; não é substituído por consulta SQLite nem por confiança em metadata do browser.
5. Aprovar a porta de lifecycle `sql-manager.signon` com `cleanup_expired(limit)` e o registo do periodic task `signon_lease_cleanup` (60 s). O host também fornece Plugin Storage isolado para a tabela de leases.
6. No phpMyAdmin 5.2.3, configurar `auth_type='signon'`, `SignonScript` para `flare_sql_manager/php/signon_script.php`, `SignonURL` e `LogoutURL` para o endpoint Gateway protegido de `signon_login.php`. O ficheiro host `config.inc.php` deve definir o servidor MariaDB fixo e, no mínimo, `ssl=true`, `ssl_ca=<CA aprovada>`, `ssl_verify=true`, `hide_connection_errors=true` e `$cfg['AllowArbitraryServer']=false`. Usar cookies `Secure`, `HttpOnly`, `SameSite`, sessão PHP em diretório próprio 0700 e ficheiro de configuração/segredo 0600. O PHP valida esses modos e usa mTLS sem proxy.
7. Fazer do Gateway o único caminho de entrada do phpMyAdmin e bloquear acesso direto ao upstream. O target deve isolar e namespacear cookies de sessão e revalidar autorização em cada pedido. A primeira implementação aceita um único servidor configurado; SignonScript não seleciona hosts dinamicamente. Vários servidores precisam de integração host-owned adicional.

O host atual ainda não compõe automaticamente um processo broker nem injeta para ele as portas HTTP/Registry/Storage. A publicação DEV e o adaptador Core → Broker não foram feitos; não instalar nem ativar o target nesta missão.

### Limite de autorização: apenas leitura

O target Gateway aprovado concede **somente** `sql-manager:view`. Por isso o broker emite credenciais MariaDB apenas com `SELECT` e `SHOW VIEW`. O phpMyAdmin pode consultar dados, mas não criar tabelas, inserir registos, alterar estruturas ou apagar conteúdo. Os testes reais solicitados de `CREATE TABLE` e `INSERT` não podem ser executados sob a política atual sem violar o privilégio mínimo. Para permitir escrita, o Atlas tem de aprovar um target/permission explícito de gestão e documentar o mapeamento seguro de operações para grants SQL; o broker não eleva `view`.

### Diagnóstico do 503 e validação desta revisão

- O primeiro 503 foi causado pela configuração host-owned: `GatewayReceiptClient` acrescentava a rota de redemption a um URL que já a continha. O Core recebeu a rota duplicada e respondeu 404; o broker converteu a falha em `signon_denied` / HTTP 403 para phpMyAdmin. O Atlas corrigiu a configuração para usar apenas a origem HTTPS.
- A inspeção do Core revelou também que a resposta atual de redemption contém `broker_id`, `gateway_id`, `target_id` além dos claims operacionais descritos no contrato. O parser estrito anterior rejeitaria essa forma depois de corrigido o URL. A versão 0.7.2 cobre a forma documentada e essa forma aditiva exata, sem aceitar claims arbitrários.
- O novo clique após instalar 0.7.2 ainda recebeu HTTP 403 em `/v1/principals`, apesar de redemption HTTP 200; a camada exata ainda não foi identificada. A versão 0.7.3 regista somente etapa e código diagnóstico seguro para separar peer mTLS, claims, resolver e provider.
- 43 testes focados passaram (17 broker/client mais regressões MariaDB, policy, SSH e utilizadores), incluindo o redaction dos diagnósticos.
- A wheel 0.7.3 foi instalada no venv isolado e aceite pelo resolver oficial do Plugin Manager; lifecycle ativo sem provider falha fechado e lifecycle desativado não publica a rota.
- A execução ampla anterior nesta worktree teve falhas nos fixtures locais do Core: `SQLiteResourceRegistry.for_plugin()` rejeita o argumento `account_context_resolver` usado por 18 testes de integração SQL Manager. O teste de MariaDB descartável também continua ignorado sem configuração delegada de laboratório.
- Os testes MariaDB reais e o fluxo HTTP real do phpMyAdmin no CT 47003 não foram executados. Falta a configuração do broker, o adaptador Core → Registry e uma credencial administrativa delegada exclusivamente ao laboratório para criar, limitar e eliminar utilizadores temporários. Não usar root genérico nem contactar CT 247.
- O phpMyAdmin 5.2.3 documenta `SignonScript`, `SignonURL` e `LogoutURL`; esta implementação segue o retorno username/password do script e mantém a autenticação HTTP no Gateway. Fontes: [Signon authentication mode](https://docs.phpmyadmin.net/en/release_5_2_3/setup.html#signon-authentication-mode) e [parâmetros de configuração 5.2.3](https://docs.phpmyadmin.net/en/release_5_2_3/config.html).
- Wheel: `47flare_sql_manager_plugin-0.7.3-py3-none-any.whl`; SHA-256 `0a3b8bf6ab346dd03d0c391819aee5c0ddad131e072afa20ee4fd4c69952f221`.
- O runtime DEV não foi alterado e o target Gateway SQL não foi ativado.
## Missão 6 — reavaliação no laboratório (14-11-2026)

### Decisão

Não foi ativado `signon` nem adicionada uma ação de abertura ao plugin. Com Plugin Contract v1.0 / Core API 1.1.0, não existe uma forma segura suportada pelo plugin para revalidar, em cada pedido subsequente do phpMyAdmin, a sessão Atlas atual, a conta selecionada, a permissão e o Resource Registry v1. O modo `signon` apenas transfere uma identidade SQL para uma sessão PHP; um ticket de uso único protege a abertura, mas não revoga uma sessão já emitida. Como o utilizador explicitamente requer não fingir revogação imediata, a integração fica bloqueada até existir a capacidade descrita abaixo. Não há código de autenticação parcial nem botão indisponível com aparência funcional.

### Estado real da CT 47003

A inspeção foi apenas de leitura. A CT está ativa e tem o snapshot `pre-atlas-app-gateway-20261113`. O phpMyAdmin 5.2.3, PHP-FPM 8.2.35 e Nginx estão presentes. A rota local `http://127.0.0.1:18772/` respondeu `HTTP/1.1 200 OK`; os módulos PHP `mysqli`, `openssl`, `session` e `sodium` estão instalados. Isto confirma disponibilidade HTTP local, não autenticação SSO nem isolamento Atlas.

Antes de qualquer ação MariaDB, foi observado o processo `mariadbd` PID 255, executável `/usr/sbin/mariadbd`, ativo desde 13-11-2026 às 19:06, escutando em `127.0.0.1:3306`. A unidade `mariadb.service` está marcada como falhada, mas o processo independente continua vivo; por isso não foi reiniciado, substituído nem se tocou no datadir. A CT não tem interface `net0`; o serviço está limitado a loopback. Não foram alterados a CT 47003, o CT 247, o Core ou outros plugins. A configuração phpMyAdmin foi mantida privada e não foi impressa.

### Reprodução mínima do bloqueio

1. `pct exec 47003 -- wget -S -q --spider http://127.0.0.1:18772/` responde `200 OK`, sem qualquer pedido ao Atlas: o endpoint HTTP local não exige sessão Atlas.
2. Uma sessão emitida pelo modo oficial `signon` permite ao phpMyAdmin continuar pedidos PHP usando a sessão PHP e a credencial SQL fornecida. O phpMyAdmin não chama `context.resources` nem introspecta a sessão Core em cada pedido.
3. A autorização nas rotas do SQL Manager é middleware do Core; não existe rota/API contratual que um processo PHP externo possa consultar para obter a identidade e a autorização corrente. Colocar o phpMyAdmin atrás de uma rota Flask normal também não é suficiente: os POST e CSRF próprios do phpMyAdmin não carregam o CSRF Core e não podem ser tratados como operações do plugin sem uma extensão de gateway autorizada.

### Capacidade host necessária

É necessária uma extensão host-owned, aprovada e versionada, sem leitura direta da base interna do Core: um gateway/reverse proxy que proteja **todos** os pedidos do phpMyAdmin e faça autorização atual no Core, incluindo identidade/sessão, conta selecionada, serviço ativo, permissão, estado e propriedade do recurso via Resource Registry v1, `server_id` e base de dados. O gateway deve rejeitar acesso direto à origem phpMyAdmin, manter CSRF próprio do phpMyAdmin para as suas operações, vincular a sessão à identidade/conta/servidor/base e invalidá-la após logout, troca de conta, revogação, desativação ou expiração. A credencial de sessão tem de ser não administrativa e limitada à base autorizada. Sem autorização corrente por pedido, TTL e token único não são substitutos de revogação.

O contrato precisa também definir uma passagem de autenticação segura para a sessão PHP `signon` (credenciais exclusivamente server-side), isolamento dos cookies/sessões por contexto de cliente e limpeza/revogação das credenciais temporárias. Só depois da aprovação desta capacidade se pode implementar e testar os cenários de login, duas contas, troca de conta, revogação, expiração, replay, CSRF, acesso direto e isolamento entre servidores.

### Validação executada e limites desta entrega

- Teste HTTP real à instância da CT 47003: `200 OK` em loopback. Não foi possível classificar isto como login autorizado/negado; a instância está fora do Atlas e sem uma via segura de sessão.
- SQL: o estado do daemon foi diagnosticado, mas não foram executadas novas operações de escrita nem alegados testes reais de sessão/isolation neste trabalho. Os testes destrutivos existentes são para MariaDB descartável e exigem um canal de execução com o código e credenciais de laboratório correspondentes; não validariam por si a integração signon.
- Nenhuma wheel foi reconstruída, pois não houve alteração de código. A versão permanece 0.4.0.
- A documentação anterior desta avaliação que descreve a CT como sem PHP/phpMyAdmin está desatualizada; o inventário acima substitui essa informação.
- Nenhuma alteração foi feita no Core/CT 247/CT 47000/CT 47001. Não foram expostos segredos.

## Resultado

A Missão 5 **não pode ser considerada concluída** com o Plugin Contract v1.0/Core API 1.1.0 e o ambiente disponível. Não instalei nem publiquei phpMyAdmin, não alterei o Core, o CT 47001, outros plugins ou o CT 247. Mantive intacta a implementação funcional da Missão 4. Não acrescentei um botão que encaminhasse para uma aplicação sem o gateway de autorização exigido.

## Versão e autenticação oficial

Na data da avaliação (13-11-2026), o download oficial identifica phpMyAdmin 5.2.3 como estável; 6.0 continua em desenvolvimento. A 5.2.3 suporta PHP 7.2–8.3 e MariaDB 5.5 ou superior. A instalação tem de ser independente da wheel e da árvore de código do SQL Manager; atualizações usam uma release independente e verificada pelo checksum oficial.

O modo `signon` é oficialmente suportado. O phpMyAdmin lê credenciais de uma sessão PHP partilhada (`SignonSession` e parâmetros de cookie) ou de um `SignonScript` que devolve utilizador/password. O exemplo oficial grava `PMA_single_signon_user`, `PMA_single_signon_password`, host e porta na sessão PHP. Isso não valida, por si só, a sessão Atlas, a conta selecionada ou o estado atual da autorização.

## Logout e revogação da lease (SQL Manager 0.7.17)

`SignonURL` e `LogoutURL` têm funções distintas no phpMyAdmin 5.2.3. O primeiro inicia a autenticação Signon; o segundo é o destino de redirecionamento depois de sair. Configurar ambos para `signon_login.php` fazia o logout cair no seletor de utilizador SQL, que respondia HTTP 200; essa resposta, por si só, não demonstrava que uma página protegida ou uma lease permanecia autorizada. A configuração correta é `SignonURL` → `signon_login.php` e `LogoutURL` → `signon_logout.php`, ambos protegidos pelo Gateway e sob o mesmo prefixo de aplicação.

`signon_logout.php` usa apenas a sessão privada `AtlasPmaSignon` do browser atual, chama `POST /v1/leases/revoke` por mTLS e só considera concluído o logout quando o broker confirma `status=revoked`. A operação MariaDB da lease bloqueia o utilizador temporário, termina ligações desse utilizador e remove-o. Um erro do broker devolve HTTP 503, limpa a password local e conserva o identificador da lease para nova tentativa; não revoga outras sessões. O worker de leases expiradas continua a ser recuperação, não substitui a revogação síncrona. Esta alteração não comprova o estado de uma tentativa HTTP 200 observada anteriormente no CT 47003: o executor oficial recusou `CT nao autorizado`, pelo que não foi possível correlacionar o pedido real, a sessão phpMyAdmin e o estado da lease.

Validação local da correção: 45 testes Python focados do broker e adaptador MariaDB passaram, incluindo revogação idempotente, falha 503, expiração, revogação administrativa de sessão e isolamento de duas leases; os seis testes HTTP PHP (incluindo os dois novos cenários logout/falha-retry) não foram executados porque não há PHP CLI nesta máquina. O resolver oficial aceitou a wheel 0.7.17, ativou a rota com falha fechada sem provider e confirmou lifecycle desativado. O executor oficial também recusou o CT 47003, por isso não houve validação HTTP/PHP ou SQL real, alteração de `config.inc.php`, instalação, nem mudança de serviço. `git diff --check` e build da wheel 0.7.17 passaram. Para ativar a correção no host, mapear `signon_logout.php` sob o mesmo prefixo Gateway protegido, manter `SignonURL` existente, e alterar apenas `LogoutURL` para o URL HTTPS absoluto desse endpoint; fazer backup do `config.inc.php` antes e restaurá-lo se a rota não passar os testes. A release atualmente instalada no DEV não foi tocada.

O SQL Manager não conserva passwords dos clientes, de propósito. Não há uma password existente que possa ser lida e copiada com segurança para o phpMyAdmin. Uma integração SSO teria de emitir uma credencial SQL temporária limitada à base selecionada e aos privilégios SQL efetivos permitidos, guardá-la apenas na sessão PHP privada, e eliminá-la/bloqueá-la ao revogar a sessão. Credenciais administrativas do provider nunca podem ser a identidade da sessão phpMyAdmin.

Fontes oficiais:

- [Downloads e matriz de versões](https://www.phpmyadmin.net/downloads/)
- [Autenticação e instalação do phpMyAdmin](https://docs.phpmyadmin.net/en/latest/setup.html#signon-authentication-mode)
- [Parâmetros `auth_type`, `SignonSession` e `SignonScript`](https://docs.phpmyadmin.net/en/latest/config.html)
- [Sessões e segurança da instalação](https://docs.phpmyadmin.net/en/latest/setup.html#securing-your-phpmyadmin-installation)

## Bloqueios de compatibilidade e operação

1. **Autorização contínua:** o phpMyAdmin é uma aplicação PHP separada. A sessão `signon` continua válida até à expiração/logout do phpMyAdmin; o contrato atual não fornece um validador externo que reavalie a identidade Atlas, conta selecionada, grants, serviço e resource em cada pedido do phpMyAdmin. Um ticket de início de sessão, mesmo curto e de uso único, não garante revogação imediata depois de a permissão Atlas ser removida.
2. **Resource Registry:** `context.resources.get(..., permission="sql-manager:view")` permite ao SQL Manager validar a base durante um pedido do plugin. O phpMyAdmin, fora desse pedido, não recebe a view do Registry. Um gateway teria de validar a sessão Atlas e repetir a validação do resource em cada pedido, incluindo após troca de conta ou desativação do plugin.
3. **CSRF:** o middleware Core exige o token CSRF Core em todos os POSTs do plugin. Os formulários e pedidos POST do phpMyAdmin usam os tokens/sessão próprios da aplicação e não incluem automaticamente o token Atlas. Uma rota proxy simples bloqueia operações de edição; contorná-la com GET ou desligar o guard seria inseguro e foi descartado.
4. **Acesso direto:** a instância central tem de estar fechada a acesso público direto, passando todas as páginas, assets, uploads e operações por um gateway que autentica e revalida Atlas. Sem esse bloqueio, o caminho do SQL Manager pode ser contornado.
5. **Sessões/servidores:** sessão PHP privada e cookies `Secure`, `HttpOnly`, `SameSite`; sessão associada a utilizador, conta, serviço, resource, servidor e base. O host precisa de um mapa confiável `server_id` → endpoint/CA TLS, com `AllowArbitraryServer=false`. A seleção de uma segunda base/servidor tem de continuar limitada também pelos privilégios SQL. Não se deve incorporar em iframe inicialmente; uma origem separada evita partilhar a sessão/cookies do Atlas, mas precisa do gateway acima.

## Ambiente observado

- CT 47003, laboratório MariaDB: sem runtime PHP e sem interface de rede; não pode executar phpMyAdmin nem descarregar dependências. O MariaDB descartável permanece reservado para testes SQL.
- CT 47001: phpMyAdmin não instalado. Tem PHP-FPM 8.2 e Nginx/Caddy em execução; é o host partilhado das demos e outros sites. Não alterei pacotes, diretórios, configuração, sites nem serviços.
- CT 47000: a leitura do catálogo privado confirmou que não existe entrada `sql-manager`. A porta `sql-manager.sql` da Missão 4 e o serviço Atlas necessário à integração também continuam sem aprovação/deployment. Não alterei catálogo ou serviço.

## Trabalho local desta missão

Foi prototipada uma página de passagem POST e uma porta `sql-manager.phpmyadmin`, mas removi-as antes do commit: essa passagem só autenticaria o início e deixaria os pedidos seguintes do phpMyAdmin fora da revalidação Atlas/Registry e incompatíveis com CSRF Core. Não ficou código parcial nem botão sem backend. Os ficheiros da Missão 4 estão intactos.

## Alterações necessárias antes da implementação

O operador Atlas tem de aprovar um serviço central independente `phpMyAdmin` (preferencialmente num CT dedicado, não no CT 47001 partilhado), mantendo o código oficial intacto, PHP-FPM isolado, HTTPS, diretório de sessões privado e ligação TLS validada aos SQL servers. A instância deve aceitar tráfego apenas do gateway.

O host precisa então de fornecer uma porta aprovada `sql-manager.phpmyadmin` com estas funções verificáveis:

- iniciar uma sessão de uso único, vinculada à identidade, sessão Atlas, conta, associação de serviço, resource ID, `server_id` e base;
- provisionar uma identidade SQL temporária não-root para essa única base e apenas com os privilégios efetivos autorizados; expiração e limpeza segura mesmo após falha;
- servir/proxyar todos os pedidos phpMyAdmin no mesmo caminho do Atlas, revalidando autorização e `context.resources` por pedido, rejeitando acesso direto e troca de conta/servidor/base;
- manter o guard CSRF Core nas operações do plugin e validar também CSRF próprio do phpMyAdmin, sem transformar operações mutáveis em GET nem desligar middleware;
- bloquear ou invalidar sessões após logout, troca de conta, revogação de grants/resource/serviço ou desativação do plugin, incluindo a credencial SQL temporária.

O contrato/plugin host atual não expõe o gateway/validador externo necessário. A implementação futura tem de obter essa capacidade através de uma extensão host-owned aprovada, sem alteração ad hoc no Core nem leitura direta das bases privadas. Enquanto essa capacidade não existir, a ação “Abrir phpMyAdmin” permanece indisponível.

## Entrega e testes

Não houve wheel nova: não ficou alteração de código do plugin. A versão continua 0.4.0. O laboratório CT 47003 não tem phpMyAdmin/PHP, portanto os testes solicitados de sessão SSO e acesso HTTP real não puderam ser executados; os testes SQL reais da Missão 4 continuam válidos, mas não demonstram integração phpMyAdmin.

O commit desta avaliação é o commit de documentação indicado na entrega da Missão 5. Não foi feito merge nem alteração nos serviços partilhados.

## Correção 0.7.5 — principal temporário do Signon

Foi corrigida a emissão de credenciais Signon: o broker utiliza agora a operação dedicada `set_signon_database_privileges`, que só aceita identidades temporárias no namespace reservado e concede exclusivamente `SELECT` e `SHOW VIEW` na base autorizada. A API normal de gestão continua a rejeitar identidades reservadas; não há fallback para a operação genérica.

Regressão reproduzida com `CredentialBroker` e `MariaDBAdapter` reais sobre transporte SQL sintético, sem contactar infraestrutura DEV: criação da lease, privilégio mínimo, ocultação do principal temporário, rejeição pela API de cliente e revogação. Resultados locais: 40 testes Python focados aprovados, incluindo 3 testes HTTP PHP; lint PHP e smoke do resolver oficial do Plugin Manager aprovados. Isto valida o contrato local, não substitui o teste end-to-end no CT 47003.

Wheel 0.7.5: `47flare_sql_manager_plugin-0.7.5-py3-none-any.whl`. SHA-256: `08158dacbb202b7c5c86ae292e4cba8a46bd812d829d9f829443af0b22fabf16`.

## Correção 0.7.6 — preservação da expiração por inatividade

O caminho POST de Signon substitui o conteúdo da sessão PHP depois de emitir a lease. Agora a rotina comum de armazenamento inclui `last_activity` atualizado, para que o getter do SignonScript aceite a lease após o redirecionamento ao phpMyAdmin. O teste HTTP exercita essa mesma rotina, chama o getter com sessão phpMyAdmin ativa e confirma que as credenciais sintéticas persistem; os testes de lease expirada e idle expirada continuam a confirmar falha segura.

## Correção 0.7.8 — erros de eliminação de base

O endpoint de eliminação de bases distingue erros operacionais sanitizados do MariaDB de indisponibilidade do adapter. Como `MariaDBError` deriva de `RuntimeError`, a ordem dos handlers importa; a resposta continua a usar HTTP 503 e só expõe o código estável da exceção, nunca SQL, credenciais ou mensagens do driver. Isto permite diagnosticar falhas de privilégio/configuração sem as confundir com falha do provider.

## Correção 0.7.7 — diretórios de sessão separados

O getter do SignonScript agora abre a sessão Atlas no `session_path` privado configurado, independentemente do `session.save_path` usado pelo processo phpMyAdmin. O caminho é validado quanto a diretório, symlink, proprietário e permissões POSIX; o getter aplica as definições de sessão restritivas e restaura o save path, parâmetros INI, cookie e sessão PMA anteriores. Falha fechada se a configuração não puder ser aplicada ou restaurada. A regressão HTTP usa diretórios PMA e Atlas distintos e verifica a leitura de credenciais, restauração de sessão e dos parâmetros originais, além dos casos de expiração.
