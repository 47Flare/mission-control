# SQL Manager — avaliação da integração phpMyAdmin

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
