# G38-I — Redução de dependências do Dashboard

## Âmbito

Base G37: `186a786372e60c86565b07c59eb1184eb14a43fe`. Esta entrega reduz acoplamento no bootstrap legado sem alterar módulos funcionais nem ativar serviços externos. Foi desenvolvida na branch isolada `agent/seth-g38-modular-dashboard`.

## Alterações

- `auth.py` utiliza `core.app.create_core_host_app` para criar o host. Deixa de importar diretamente os módulos legados para registo, deixa de executar diretamente os seus inicializadores/migrações e não contém chamadas `app.register_blueprint`.
- Novo `legacy_dashboard_composition.py` define fontes legacy fixas, dependências, políticas por endpoint/método e adapters de lifecycle. Os 12 blueprints existentes e o estado de dashboard são montados no mesmo Plugin Manager antes de servir pedidos. As funções e handlers de negócio continuam nos módulos existentes.
- Migrações `migrate_client_permissions` e `migrate_user_accounts` só executam através do adapter quando `FLAREBO_LAB="1"`. Inicializadores existentes de schema continuam no lifecycle do bootstrap legado.
- Login Google bem-sucedido, logout e seleção de contexto usam a interface `LegacySessionLifecycle`; a troca efetiva de contexto roda o token CSRF. A autoridade de sessão e permissões continua a ser o formato legado e `clients.py`.
- Nova `core/oauth_lab.py` fornece state OAuth sintético persistente, limitado à raiz temporária existente, com consumo único serializado por SQLite. O fluxo OAuth operacional Authlib em `auth.py` não usa esta store.
- A composição modular laboratorial aceita `SQLiteLabAuditSink` explicitamente. Não se liga auditoria operacional nem se altera o runner normal para SQLite de produção.

## Compatibilidade e segurança

As políticas são um controlo de entrada adicional; os módulos conservam as suas verificações de recursos. `LegacyAuthorization` delega na autoridade existente, sem criar uma segunda base de permissões. `LegacyCSRFGuard` mantém a validação/token existente, incluindo a classificação sanitizada de rejeições do formulário Email. Sessões e contexto não são aceites a partir de parâmetros arbitrários: os adapters obtêm a identidade da sessão Flask e os recursos continuam a validar contexto no módulo proprietário.

A composição do Dashboard legado ativa o conjunto fixo dos 12 adapters legacy. Portanto, o uso do Plugin Manager centraliza montagem e lifecycle, mas não prova opcionalidade individual desses módulos no Dashboard legado. Falhas durante registo Flask não têm rollback geral; uma instância parcialmente composta tem de ser descartada antes de ser servida.

Não foram chamados fornecedores OAuth, Stalwart, MariaDB, agentes Filer, Ticker, CTs ou serviços externos. Não foram usados dados operacionais. Não houve alteração de serviços nem publicação.

## Desacoplamento: antes e depois

| Área | G37 | G38 | Limite atual |
|---|---|---|---|
| Construção host | `auth.py` criava diretamente Flask | Factory de host Core compartilhada | `auth.py` continua composition root normal |
| Registo de blueprints | Support passava pelo Manager; restantes eram diretos | 12 blueprints legacy passam pelo Manager | Todos ativados em conjunto; adapters não equivalem a plugins legacy removíveis |
| Imports de módulos | Imports de todos os blueprints e `maily.legacy_host` em `auth.py` | Só `clients` e composition helper permanecem diretamente; composição importa módulos no lifecycle | `clients.py`, legacy host e os módulos concretos continuam requisitos do percurso normal |
| Inicialização | Inicializadores/migrações chamados no corpo de `auth.py` | Callbacks executados pelo lifecycle; migrações de permissões/contas apenas no laboratório | `CREATE TABLE IF NOT EXISTS` existente ainda ocorre; sem migração de schema operacional transferida |
| Sessão/CSRF | Transições escritas diretamente em callbacks e seleção | Login/logout/contexto chamam ciclo de sessão compartilhado | Ciclo delega a escrita/renovação ao host e persiste sessão Flask legado |
| OAuth | Authlib/Google em `auth.py` | Inalterado operacionalmente | OAuth Core e SQLite state são provas sintéticas, sem paridade operacional |
| Funcionalidades do Dashboard | Bootstrap legado | Mesmo conjunto de blueprints e rotas do legado | Publicação não consultada; matriz Legacy/Modular/Publicado não foi provada |

## Testes

Execução independente na worktree, através de `dev/test.ps1`:

- 586 testes contabilizados.
- 569 aprovados.
- 17 ignorados pelo runner existente; não contam como aprovados (10 testes Filer Linux e 7 testes legados Email).
- 0 falhas, 0 erros, 0 falhas esperadas.
- `git diff --check`: aprovado.

Os testes usam SQLite, identidades e serviços sintéticos no isolamento G9.3. Incluem regressão de navegação/autorização/Tickets, rotação CSRF ao mudar conta, lifecycle de sessão, consumo concorrente/expiração OAuth laboratorial e integração do sink de auditoria laboratorial. Não foram executados testes de browser, OAuth Google, publicação ou dependências Linux ignoradas.

## Estado Git e entrega

- Branch de trabalho: `agent/seth-g38-modular-dashboard`.
- Commit de implementação: `be29e70` (`refactor(core): compose legacy dashboard through plugin manager`).
- Commit documental/manifesto: pendente no momento da preparação deste relatório.
- Push, merge e publicação: não realizados.
- Código de plugins nativos, `main`, `develop`, serviços partilhados e demos WooCommerce: não alterados.

## Parecer por âmbito

- **Redução efetiva do bootstrap:** GO condicionado — imports, inicialização e registo direto de 12 blueprints foram retirados de `auth.py`; adapters os compõem através do Core.
- **Core modular e contratos:** GO condicionado — composição sintética e adapters legacy passam a mesma API/lifecycle; Core e plugins continuam no mesmo processo, sem sandbox.
- **Identidade, permissões e sessões:** GO condicionado — autoridade única `clients.py` preservada e mudança de contexto roda CSRF; comportamento coberto apenas com fixtures sintéticas.
- **OAuth:** NO-GO operacional — Google/Authlib permanece em `auth.py`; a nova store atómica é laboratorial e não foi ligada ao callback real.
- **Plugins nativos Filer/Maily/SQL-Eler/Ticker:** GO para preservação/regressão da suite; a G38 não altera os packages nem comprova novo carregamento operacional.
- **Dashboard completamente desacoplado:** NO-GO — rotas do host, navegação, hooks, monitorização, OAuth e autoridade `clients.py` permanecem acoplados.
- **Publicação operacional:** não avaliada nem autorizada nesta missão.

## Próximas etapas

1. Separar rotas próprias do host por domínio com adapters/lifecycle e testes de paridade, mantendo auth e autorização canónicas.
2. Migrar OAuth Google apenas quando o Core tiver provider verificado, state store operacional apropriado e equivalência demonstrada; não ligar a store SQLite laboratorial.
3. Criar montagem do Dashboard que possa omitir/desativar módulos legacy com dependências opcionais explícitas e prova por módulo.
4. Rever a inicialização de schema e o modo de falha do composition root antes de alterar o bootstrap por omissão.
