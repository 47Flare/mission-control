# Atlas — Application Gateway: avaliação e implementação candidata

> **Atualização 2026-11-14:** a avaliação inicial abaixo foi seguida pela implementação candidata da extensão `application-gateway-authorization/1.0.0` em `core/application_gateway.py`. O protocolo, host API mTLS, proxy independente e testes HTTP sintéticos estão agora no branch `feature/atlas-application-gateway`. Consulte [`APPLICATION_GATEWAY_AUTHORIZATION_V1.md`](APPLICATION_GATEWAY_AUTHORIZATION_V1.md) para o contrato atual e [`APPLICATION_GATEWAY_LAB_DEMO.md`](APPLICATION_GATEWAY_LAB_DEMO.md) para o que foi efetivamente demonstrado. A integração phpMyAdmin em CT47003 continua bloqueada pela ausência de rede até CT47000 e por falta de isolamento do upstream; não foi declarada operacional.

**Estado:** decisão técnica documentada; não existe ainda um gateway operacional nem contrato estável para aplicações Web externas. Não foi publicado código de gateway.

**Referência Atlas:** Plugin Contract v1.0 / Core API 1.1.0 / Resource Registry v1. A release standalone observada no CT 47000 é `atlas-plugin-infrastructure-1fd3e57`; o Core estava `active/running` e `/core/health` respondeu HTTP 200.

**Plugin consultado:** SQL Manager, branch `feature/sql-manager-plugin`, commit documental atual referido na missão `f715bb6`, documento `docs/SQL_MANAGER_PHPMYADMIN.md`. A worktree e os ficheiros do plugin não foram alterados.

## Decisão

Não introduzir nesta fase um proxy parcial, uma rota de passagem ou uma exceção CSRF. Os contratos Atlas atuais não permitem que um processo externo valide a sessão Atlas e reavalie autorização/resource em cada pedido. A integração só deve avançar depois de existir um contrato host-owned para sessão remota revogável, validação por pedido e isolamento por origem, e de o laboratório conseguir executar o phpMyAdmin real.

Esta decisão não rejeita a capacidade genérica. Define as fronteiras que a implementação tem de cumprir para servir plugins diferentes sem código específico no Core.

## Contratos existentes e limites

| Capacidade | Estado no DEV observado | O que não resolve |
|---|---|---|
| Plugin Contract v1 / API 1.1.0 | Implementado e ativo | O ciclo normal de uma rota Flask plugin não autentica pedidos enviados a outro processo Web. |
| Identidade, autorização e CSRF de rotas plugin | Aplicados pelo Core em cada pedido de rota do plugin | Os formulários internos do phpMyAdmin não transportam o CSRF do Core; não é seguro remover o guard global nem transformar POST em GET. |
| Resource Registry v1 | Implementado; resolve recursos/serviços no contexto de uma chamada Core/plugin | Não é serviço de autenticação HTTP, introspeção de sessão ou emissão de sessões externas. |
| `core.plugin_storage`, `core.account_context`, `context.resources.own_services(...)` | Presentes na release standalone ativa | Não fornecem proxy, sessão externa, inspeção HTTP nem credenciais SQL temporárias. |
| `SessionLifecycleService` | `establish`, `rotate_csrf`, `renew`, `expire` e `invalidate` | Não cria um identificador de sessão servidor, não expõe introspeção para outro processo e não oferece um registo durável de sessões externas. A implementação atual limpa a sessão Flask e roda CSRF. |
| SQL Manager | Branch `feature/sql-manager-plugin`, versão 0.4.0; a avaliação anterior removeu o botão/POST de passagem incompleto | Não existe uma integração phpMyAdmin funcional que deva ser preservada. |

Um reverse proxy no mesmo origin/path do Core também não é uma alternativa segura: o conteúdo JavaScript do phpMyAdmin passaria a partilhar a origem do Dashboard e poderia tentar operações same-origin com a sessão do utilizador. O proxy precisa de origem separada e de uma fronteira de autorização no servidor.

## Arquitetura candidata, genérica

1. **Gateway fora do processo Flask**, com origem própria. O Core continua utilizável se o gateway ou a aplicação remota estiverem indisponíveis. O Core não importa phpMyAdmin nem conhece a implementação interna da aplicação.
2. **Target configurado pelo host.** O manifesto pode declarar a aplicação, permission, tipo/ID de recurso e integração de autenticação; o host associa um identificador de target a um upstream fixo. Nenhum URL, host, porta ou esquema vindo do browser escolhe o destino. A política de rede impede acesso direto ao upstream.
3. **Sessão de gateway com âmbito mínimo.** O lançamento é um código de utilização única, enviado por POST, vinculado a utilizador, sessão Atlas, conta ativa, associação de serviço, resource ID/type, permission, plugin ativo e target. Não contém password nem credencial administrativa; não é incluído em URL, logs ou referrer. Depois da troca, o browser recebe somente um cookie de gateway `Secure`, `HttpOnly`, `SameSite=Strict`, com duração e inatividade limitadas.
4. **Introspeção Core em todos os pedidos HTTP.** Um canal privado gateway→Core valida o registo do lançamento e reavalia identidade, sessão ainda ativa, conta selecionada, membership, pacote/serviço, permission, resource, estado do plugin e target para o método e recurso pedidos. Indisponibilidade do Core nega o pedido. IDs/claims submetidos pelo browser não são autoridade.
5. **Revogação de sessão real.** O Core precisa de um registo servidor de sessão/época que permita ao gateway distinguir login ativo de uma cópia antiga do cookie. Logout, renovação/reautenticação, troca de conta, revogação de grant/serviço/resource e desativação do plugin têm de invalidar lançamentos seguintes. A autorização continua a ser reavaliada mesmo que a sessão esteja ativa.
6. **Adapter de autenticação do plugin.** O gateway trata de transporte, origem, limites, encaminhamento de cookies/headers e autorização; o plugin fornece, por interface genérica e server-side, o material de autenticação mínimo que a aplicação externa exige. Credenciais nunca chegam ao browser nem são encaminhadas como cookies Atlas. O plugin continua responsável pelos seus recursos e por obter credenciais delegadas adequadas.
7. **Proxy estrito e CSRF nativo.** Preservar corpo, método, redirects e tokens/cookies da aplicação remota sem converter operações mutáveis. Remover `Cookie`, `Authorization` e headers hop-by-hop antes de encaminhar; reescrever cookies de sessão para a origem exclusiva do gateway. Aplicar limites de tamanho, timeout, rate, tipos de conteúdo, destinos e auditoria sem payloads/segredos.

O desenho do item 3 evita colocar o cookie Atlas dentro da aplicação externa; a referência do Core é mantida server-side e validada pelo Core. A implementação ainda precisa de definir protocolo de introspeção, proteção entre processos, estados, rotação e concorrência antes de estabilizar qualquer API do SDK.

## phpMyAdmin e credenciais SQL

Na verificação de 2026-11-13, a série phpMyAdmin 5.2 era a estável com suporte ativo; 6.0 estava em desenvolvimento. A referência de release consultada é 5.2.3, que suporta PHP 7.2+ e MariaDB/MySQL 5.5+. Usar o arquivo oficial com verificação de assinatura/hash no laboratório; não incorporar o código phpMyAdmin na wheel nem no processo Core.

O modo `signon` do phpMyAdmin consome credenciais preparadas numa sessão PHP ou num `SignonScript`. Isso implementa o login do phpMyAdmin, mas não revalida a autorização Atlas em cada pedido. O seu token/sessão não substitui a introspeção do gateway.

Não usar credenciais administrativas globais. A integração terá de provisionar uma conta SQL temporária para a base exata e os privilégios autorizados, com expiração, rotação, auditoria e limpeza. A documentação oficial MariaDB esclarece que `DROP USER` não encerra automaticamente ligações já abertas; é necessário terminar as conexões (por exemplo, `KILL CONNECTION`) ou usar uma opção que as encerre. Operações já executadas ou confirmadas antes da revogação não podem ser revertidas pelo gateway. A política tem de limitar também operações e duração de consultas no servidor SQL.

`only_db`/ocultar bases no phpMyAdmin limita a apresentação, não substitui privilégios SQL do servidor; o isolamento efetivo tem de ser aplicado pela conta SQL.

## Laboratório observado e preparação

- CT 47003 (`sql-manager-lab`) está em execução, é unprivileged e só apresenta loopback; não há interface de rede configurada. Foi criado o snapshot `pre-atlas-app-gateway-20261113` antes da preparação.
- MariaDB 10.11.19: `mariadb.service` permanece `failed`, com `status=226/NAMESPACE`; o journal identifica `Failed to set up mount namespacing: /run/systemd/unit-root/proc: Permission denied`. Existe também um processo `mariadbd` separado do systemd, ligado a `127.0.0.1:3306`, usando `/var/lib/mysql`. A árvore contém a base sintética `codex_lab_diag17eaa984`, mas a origem e o ciclo de vida do processo não são suficientemente claros para declarar esse datadir descartável. Não alterei nem reutilizei essa instância.
- Para preparar a validação sem alterar a MariaDB existente, instalei na CT PHP 8.2.35 com PHP-FPM e extensões necessárias, e Nginx. Os pacotes foram obtidos a partir dos repositórios Debian e comparados com os SHA-256 dos índices APT antes da instalação.
- O phpMyAdmin oficial 5.2.3 foi instalado em `/opt/phpmyadmin`; o arquivo oficial foi verificado pelo SHA-256 `12ba1c425fa4071abbd4e7668c9ebdeac0b0755a467a6d6d5026122bb47c102b`. O Nginx serve apenas em `127.0.0.1:18772` e o PHP-FPM está ativo. Uma requisição HTTP local real a `/` devolveu `200` e a página identificou phpMyAdmin. Não foram criadas contas SQL, bases, credenciais nem dados de teste.
- Nginx/PHP-FPM e phpMyAdmin existem apenas na CT 47003. A CT 47001, Caddy/Nginx partilhados, CT 247, rede do node1 e bases de clientes não foram alterados.

A preparação demonstra que o phpMyAdmin pode executar no laboratório, mas ainda não constitui um protótipo de gateway: não há MariaDB descartável com credenciais limitadas, nem sessões Atlas sintéticas, introspeção por pedido, proxy ou testes de autenticação/revogação.

## Validação executada

Os testes de baseline existentes para lifecycle de sessão, Resource Registry e composição standalone foram executados nesta branch:

```text
tests.test_g48_core_session_policy
tests.test_core_resource_registry
tests.test_standalone_composition
23 testes aprovados
```

Estes testes validam primitives Core, não validam um gateway nem a integração phpMyAdmin. Não foram feitos pedidos HTTP ao phpMyAdmin, não foi criada credencial SQL e não foram executados os cenários end-to-end da missão.

## Gate para implementação

Antes de adicionar uma API estável ao Core/SDK:

1. Disponibilizar no CT 47003 um PHP-FPM isolado e o phpMyAdmin oficial 5.2.3, com arquivos verificados; iniciar/recriar uma MariaDB exclusivamente descartável e confirmar que não contém dados de cliente.
2. Implementar e testar primeiro o registo de sessão Atlas revogável e o canal privado de autorização por pedido; a API deve falhar fechada e não aceitar identidade/conta/resource como claims autoritativos do browser.
3. Implementar o gateway genérico em processo separado e provar isolamento de origem, não encaminhamento de cookies Atlas, CSRF nativo, redirects/cookies, access denied, account switch, revogação, timeout e falha do Core.
4. Só então integrar um adapter SQL Manager via porta host-approved e executar o phpMyAdmin real contra a MariaDB descartável, incluindo teste de privilégios SQL e terminação de conexão na revogação.
5. Submeter qualquer rota pública/origin ou alteração de Edge ao agente responsável numa intervenção separada. Esta avaliação não altera Caddy, DNS, firewall nem CT 47001.

Até estes gates passarem, o SQL Manager deve manter “Abrir phpMyAdmin” indisponível. Não existe contrato Gateway estável anunciado no SDK. O primeiro bloqueio operacional concreto para os testes completos é obter uma MariaDB descartável com lifecycle controlável dentro do CT unprivileged; não se deve desativar a proteção de namespaces do container para contornar a falha atual.

## Fontes oficiais consultadas

- [Downloads, versões e requisitos do phpMyAdmin](https://www.phpmyadmin.net/downloads/)
- [phpMyAdmin 5.2.3 — signon e segurança de instalação](https://docs.phpmyadmin.net/en/release_5_2_3/setup.html)
- [phpMyAdmin 5.2.3 — configuração `SignonSession`/`SignonScript`](https://docs.phpmyadmin.net/en/release_5_2_3/config.html)
- [MariaDB — `DROP USER` e ligações existentes](https://mariadb.com/docs/server/reference/sql-statements/account-management-sql-statements/drop-user)
- [MariaDB — terminar ligações e queries](https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/kill)
- [PHP — parâmetros de cookie de sessão](https://www.php.net/manual/en/function.session-set-cookie-params.php)
