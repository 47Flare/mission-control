# SQL Manager — avaliação da integração phpMyAdmin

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
