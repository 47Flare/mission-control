# G34-I — Dashboard modular bootstrap

## Resultado

Foi acrescentada uma application factory modular comum sobre Core API 1.1.0 e o Plugin Manager existente. A factory recebe `CoreServices`, configuração, plugins ativados e templates; usa o catálogo estático e lazy dos quatro plugins. Nenhum plugin é ativado por omissão. Support legado é opcional e passa pelo mesmo `PluginContext`, autorização Core e guard CSRF.

Os adapters de compatibilidade foram extraídos para `core/legacy_adapters.py`. Identity, autorização, contexto de cliente/alojamento e Tickets continuam a delegar em `clients.py`/`support.py`; não foi criada uma segunda base de identidade ou permissões. `LegacyAudit` é explicitamente um logger de laboratório e não satisfaz a necessidade de auditoria durável da aplicação real.

O runner continua a aceitar `FLAREBO_BOOTSTRAP=legacy|modular`, com `legacy` por omissão. A composição local `core.dashboard_lab` prepara separadamente os dados sintéticos e continua a ativar apenas `legacy-support` por omissão. A factory modular Core não prepara esquema, não lê configuração OAuth, não importa `auth.py` e não ativa adapters operacionais. A aplicação Flask de quatro plugins foi composta em testes com portas e configuração sintéticas.

## Base e governança

- Branch: `integration/bo-g4`.
- HEAD de entrada confirmado: `aa930797bbadd07be4c6260da8946f99abe84e08`.
- Worktree limpa antes das alterações.
- Regras consultadas: `AGENTS.md`, `docs/development/WORKFLOW.md`, `docs/development/INTEGRATION.md` e `docs/core/PLUGIN_CONTRACT_V1.md`.
- `docs/core/G33.1-I-REPORT.md` foi consultado. Não foi encontrado um artefacto separado com o nome `G33.1-A`; não se inferiu parecer adicional desse ficheiro.
- Nenhuma worktree de agente, CT ou serviço foi alterado ou contactado.

## Interfaces e composição

Nova entrada pública: `core.dashboard.create_modular_dashboard_app(...)`.

- `secret_key`: fornecido pelo host, validado pela factory Core; não lido de ficheiro.
- `services`: `CoreServices` fornecido pelo host, incluindo Identity, Authorization e Audit.
- `enabled_plugins`: conjunto explícito; vazio por omissão.
- `include_legacy_support`: opt-in explícito para o adapter Support existente.
- `config`, `template_folder`, `csrf_protector`: injeção explícita para o host.
- Catálogo: `core_plugin_sources()`; factories mantêm imports lazy e allowlist do contrato.
- Falha Maily: ativar `maily` sem o bundle tipado `plugin_ports["maily"]` resulta em erro antes da composição.
- CSRF: usa sessão legada (`csrf`) durante migração e validação Core central; métodos mutáveis continuam protegidos antes da autorização.
- Nenhum inicializador de banco é chamado pela factory.

### Adapters de compatibilidade

| Adapter | Fonte de autoridade atual | Limite |
|---|---|---|
| `LegacySessionIdentity` | Sessão Flask assinada e `clients.current_user/current_account_context` | OAuth, login/logout e renovação continuam no legado; ainda não há integração da rotação Core CSRF nesses ciclos. |
| `LegacyAuthorization` | `clients.require_client_module` e `support.context_permission` | Delegação às políticas existentes; política de Tickets adicional permanece em `support.py`. |
| `legacy_client_context` | `clients.current_account_context` | IDs/contexto resolvidos no servidor. |
| `legacy_hosting_context` | `hosting_assignments` consultada através de `clients.connect()` | Adapter transitório; exige request/app context e revisão de autorização por módulo ao migrar rotas. |
| `LegacyAudit` | Logger local | Laboratório apenas; falta `AuditSink` durável e integrado com auditoria existente. Não é adequado para cutover. |

## Testes

Teste dirigido: `tests.test_modular_dashboard_lab` + `tests.test_core_plugin_catalog`.

- Core sem plugins e rota de health.
- Composição modular explícita dos quatro plugins.
- Tickets montados através do manager.
- Dois clientes sintéticos: listagens separadas e tentativa de acesso cruzado a Ticket devolve 404. Uma delegação de Tickets foi autorizada e a revogação subsequente bloqueou a sessão.
- Sessão administrativa existente, CSRF antes do handler e pedido anónimo negado.
- `auth.py` não importado pela factory modular.
- Catálogo existente cobre plugin ausente/desativado/incompatível, autorização, CSRF, falha controlada e ativação individual.
- Fixtures e configurações são sintéticas; testes não contactam fornecedores.

- Testes dirigidos `tests.test_modular_dashboard_lab` + `tests.test_core_plugin_catalog`: **20 aprovados**, zero falhas.
- Suite `dev/test.ps1`: **560 executados, 543 aprovados, 17 ignorados, zero falhas**.
- Os ignorados são 10 casos Filer que exigem Linux e 7 testes Email antigos suspensos para reconciliação; não são contabilizados como aprovados.
- `dev/test.ps1` usou a `.venv` local Python 3.12 e o runner G9.3, que restringe SQLite à pasta temporária, bloqueia rede e criação de processos externos.
- O runner modular foi exercitado por importação controlada; a rota OAuth de fixture devolveu 403 e identificou que o OAuth real está desativado. O default `legacy` do selector foi verificado no runner; a suite também executou regressões do Dashboard legado e do callback OAuth sintético.
- `git diff --check`: aprovado antes do commit.

## Análise do bootstrap legado

`auth.py` mantém responsabilidades de composição e domínio. Importa diretamente `clients`, `hosting`, `activity`, `databases`, `email_manager`, `settings`, `servers`, `php_manager`, `resources`, `domain_manager`, `file_manager`, `support` e `maily.legacy_host.create_legacy_maily_services`, além de Flask, Authlib OAuth, socket/subprocess e módulos de configuração/tempo.

No import de `auth.py`, o código observado lê `google-oauth.json` e `session.key` em `/var/lib/47flare-bo`, cria Flask, define a localização da SQLite, regista 12 blueprints, injeta serviços Maily no host legado, chama `initialise()` de clients/hosting/servers/databases/php/resources/domain/email/settings/support, executa migrações de permissões/contas e cria tabelas de Dashboard. Depois configura cookies e cria o cliente OAuth. Portanto, `auth.py` não pode ser importado pela nova factory nem por testes fora do runner de fixtures sintéticas.

### Imports legados ainda por desacoplar

1. Imports de domínio/blueprints listados acima: mover cada módulo por grupo de rotas e injetar serviços, sem registrar duas vezes os mesmos endpoints.
2. `maily.legacy_host`: manter como bridge do bootstrap legado até haver cutover auditado; o composition root modular deve receber `MailyServices` explicitamente.
3. `authlib.integrations.flask_client.OAuth` e leitura de ficheiros OAuth: extrair para provider/factory de autenticação; criar e testar callbacks sintéticos antes de migrar login.
4. `socket`/`subprocess` e rotas operacionais: deixar fora do Core novo e migrar apenas com portas e políticas por recurso.
5. Inicializadores: substituir chamadas implícitas no import por lifecycle/ações versionadas e seguras; não tratar `migrations/current_*.sql` como runner automático.
6. `tool_catalog`, contexto de navegação, filtros, CSP e rotas inline: inventariar consumidores e migrar de forma incremental.

## Matriz de paridade

| Função | Legado local | Modular Core G34 | Publicação atual |
|---|---|---|---|
| Sessões de cliente e admin | Implementadas no `auth.py`/`clients.py` | Sessão legada consumida por adapters em laboratório | Não verificada nesta missão |
| OAuth Google | Configurado no legado; callbacks reais existem | Não migrado; runner local substitui callback e recusa-o | Não verificada |
| Identity, memberships e autorização | `clients.py` | Adapter delega nas mesmas regras para Tickets; capacidades de outros plugins dependem do serviço host fornecido | Não verificada |
| Tickets | Blueprint e políticas em `support.py` | Migrado em composição laboratorial; isolamento entre dois clientes testado | Não verificada |
| Maily/Email | Rotas legadas e bridge explícita | Plugin compõe com serviço sintético; operações reais permanecem fechadas e dependem das portas do host | Não verificada |
| Filer | Rotas legadas; adaptadores operacionais desligados | Plugin compõe sem adaptador operacional; UI/runtime não promovidos por esta factory | Não verificada |
| SQL-Eler | Rotas laboratoriais e legado | Plugin compõe sinteticamente; provider operacional não ativado | Não verificada |
| Ticker | Serviços e testes laboratoriais | Plugin compõe com configuração padrão; worker/transporte não ativados | Não verificada |
| Restantes áreas Dashboard | Legado | Não migradas por G34 | Não verificada |
| Inicialização de schema | Implícita em `auth.py` | Não ocorre na factory Core; setup lab é etapa separada | Não verificada |
| C7.1-F2 | Percursos existentes no legado | Código não alterado; regressão sintética coberta pela suite central | Equivalência não verificada |

## Mapa de dependências

- `core.dashboard` → `core.app` → `PluginManager` → catálogo estático/lazy.
- `core.dashboard_lab` → `core.dashboard` + setup sintético + apresentação Support legado.
- `core.legacy_adapters` → `clients.py` e, no domínio Tickets, `support.py`.
- `clients.py` permanece autoridade para utilizadores, memberships, contextos, permissões de módulos, delegações e revogações.
- `support.py` permanece autoridade para permissões específicas de Tickets, mensagens e notificações.
- Plugins continuam no processo Core; allowlist de `plugin_ports` limita exposição acidental, não é sandbox contra código Python malicioso.
- Maily, Filer, SQL e Ticker mantêm os próprios gates; composição não equivale a ativação operacional.

## Instruções de integração seletiva de Filer e Maily

1. Atualizar a worktree do agente só após coordenação e confirmação de ausência de escrita; preservar a branch histórica.
2. Rever o delta aprovado e hashes, sem merge integral automático.
3. Garantir factory `create_plugin()` compatível com `PLUGIN_CONTRACT_V1.md`, sem import de `auth.py` ou fallback para módulos Dashboard.
4. Adicionar só o bundle de serviço tipado do plugin à composição confiável; ativar o ID explicitamente em `enabled_plugins`.
5. Para Filer, ausência de `read_adapter` deve manter a UI/runtime indisponível e não iniciar agente/DynamicReader. Para Maily, `MailyServices` é obrigatório; manter as cinco travas fechadas.
6. Testar composição isolada e combinada com Support e demais plugins, CSRF, autorização, isolamento por conta, imports sem efeitos, e falha de inicialização. Não registar rotas legadas duplicadas.
7. Não migrar OAuth nem bootstrap publicado por efeito lateral desta integração. Publicação exige missão e autorização separadas.

## Limitações e decisão

G34 prepara um composition root reutilizável e prova a composição sintética. Não substitui o Dashboard legado, não migra OAuth, não fornece auditoria durável nem demonstra equivalência com a publicação. C7.1-F2 foi preservado e validado apenas pelos testes sintéticos existentes. A modularização completa permanece por fazer.
