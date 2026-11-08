# G35-I — Consolidação modular do Dashboard

## Resultado

G35 integra seletivamente as atualizações G34 do Maily e do Filer, mantém SQL-Eler e Ticker na proveniência G25, formaliza portas Core para ciclo de sessão e contexto, e acrescenta um sink SQLite persistente exclusivamente laboratorial. A factory modular existente continua a usar o catálogo comum, aceita zero plugins por omissão e não importa `auth.py`. O bootstrap local continua a escolher `legacy` por omissão.

**Estado:** candidata G35 para auditoria independente. Não é Dashboard desacoplado, não demonstra paridade com a publicação e não autoriza ativação operacional.

## Base, fontes e pareceres

- Central de entrada: `integration/bo-g4`, `df494d0de941dabb5a4e26da02dd10cce86503dc`.
- Maily: `agent/maily`, `fedf3415f23fb85ff8be4576063eada75b8c6967`; pai imediato `4b882ccecc165c341968775cc1039e5706776bf5`.
- Filer: `agent/filer`, `e63f75fb1d14edeb2c65e412121887212279a961`; pai imediato `7dc2b6863f5dcb8cc0fa171e946ab08e110e7743`.
- As duas branches fonte e a central estavam limpas antes da integração. As branches de agentes não foram alteradas.
- Os deltas dos agentes não descendem da central G34. Não foi feito merge integral; foram selecionados os caminhos dos commits fonte. Destinos centrais existentes foram comparados com os pais dos commits antes da aplicação.
- Foi consultado o relatório G34-I. Não foi encontrado um artefacto separado G34-A; não se infere um parecer independente que não esteja disponível.
- G25 mantém a proveniência de SQL-Eler e Ticker. Os SHAs integrais de fonte/integração e os hashes de conteúdo presentes estão no manifesto G35.

## Integração Maily

Foram incorporados todos os caminhos alterados pelo commit G34 Maily selecionado, conforme a enumeração Git registada no manifesto: handlers Email e Settings dentro do pacote, motor laboratorial, adaptadores/transporte, factories de blueprint, fachadas de compatibilidade, testes e documentação. Os blobs resultantes coincidem com a fonte aprovada onde indicado no manifesto.

`maily/legacy_host.py` foi preservado da central G34. É um adapter transitório utilizado por `auth.py`; não faz parte do delta novo Maily e não é importado por `maily.plugin`. As fachadas `email_manager.py` e `settings.py` permanecem para consumidores legados. A funcionalidade modular não depende de importar handlers do root Dashboard.

## Integração Filer

Foram incorporados seletivamente as rotas do plugin, os documentos G34, o adapter Core e o bridge legado `file_manager.py`. Os testes centrais existentes foram preservados e receberam três verificações G34, sem substituir fixtures de IDs de conta válidos.

Adaptações justificadas: no adapter Core e no bridge legacy, o ator Superadmin usa o literal `superadmin` exigido por `FileAccessContext`; nomes arbitrários como `superadmin:<id>` falham o contrato central. Os IDs de conta continuam a obedecer à validação central de 32 caracteres hexadecimais. Os hashes de origem e resultado estão discriminados no manifesto.

O bridge conserva os endpoints legados usados pela CSP e pelo Dashboard. `FILES_READ_ADAPTER` continua sem configuração operacional por omissão; DynamicReader/agente não são iniciados. Os testes Linux de engine/processo do Filer continuam pendentes nesta máquina Windows.

## Interfaces Core, sessões e auditoria

`CoreServices` expõe `SessionLifecycleService` opcional, com `rotate_csrf()` e `invalidate()`. `LegacySessionLifecycle` chama a rotação CSRF instalada pelo host ou, na ausência dela, roda a chave legada `csrf`; a invalidação limpa a sessão e roda um novo token. O adapter não autentica, não executa OAuth, não altera expiração e não está ligado ao login/logout de `auth.py`.

As interfaces atuais para identidade, autorização, contexto de cliente/alojamento e delegação são reutilizadas. `LegacySessionIdentity`, `LegacyAuthorization`, `legacy_client_context` e `legacy_hosting_context` continuam a delegar para `clients.py`/`support.py`. A autorização é reavaliada por pedido; delegações e revogações continuam sob as regras existentes. Não foi criada uma base de identidades nem uma policy store paralela.

`SQLiteLabAuditSink` implementa `AuditSink` em módulo opt-in: exige raiz de laboratório já existente, recusa destino fora dela, escreve eventos estruturados com timestamp UTC e rejeita campos cujo nome indique credenciais, tokens, cookies, sessões ou chaves. A factory não o instancia. Persistência operacional, catálogo de eventos obrigatórios e integração com `clients.py`/Support continuam por fazer; não houve alteração de schema real.

Para a futura integração, os produtores devem emitir eventos sem payload desnecessário, por exemplo `auth.login`, `authorization.permission_changed`, `authorization.delegation_changed`, `authorization.revoked`, `plugin.operation` e `plugin.initialization_failed`, com `actor`, `scope`, resultado e identificador de correlação quando aplicável. O sink implementa armazenamento genérico, não garante que esses fluxos já estejam instrumentados.

## Factory, independência e composição

`core.dashboard.create_modular_dashboard_app` continua a usar `core_plugin_sources()` sem caminhos específicos por plugin. A ativação é explícita e o default é zero plugins. Os testes provam composição Core-only, cada plugin isolado, quatro plugins combinados, omissão individual, ausência de import quando desativado e continuidade dos plugins restantes quando um loader simula pacote removido. O teste de atualização independente substitui a implementação e versão sintéticas do Ticker, verifica a nova rota e confirma que as fontes dos outros plugins são os mesmos objetos.

Isto valida composição numa app Flask nova. Não demonstra hot reload; atualização requer novo processo/app. A inicialização permanece staged: Flask não oferece rollback universal de blueprints, e a factory não devolve a app se a montagem/inicialização fatal falhar.

Support/Tickets continua preservado no adapter legado e na composição laboratorial. As políticas e os testes de isolamento por cliente, delegação e revogação continuam ativos.

## Bootstrap `auth.py` e migração OAuth

`auth.py` não foi modificado nem importado pelo Core modular. Continua a importar diretamente os módulos legados e a registar/inicializar áreas do Dashboard, incluindo a ponte Maily/Filer. O runner preserva `FLAREBO_BOOTSTRAP=legacy|modular` e o default `legacy`.

Classificação do bootstrap e dos acoplamentos observados:

| Classe | Responsabilidade/imports observados | Decisão G35 |
|---|---|---|
| **A — Core** | Flask/app, identidade autenticada, sessão/CSRF, autorização, contexto cliente/alojamento, navegação transversal e composition root | Portas Core reutilizáveis preparadas; autoridade atual continua nos serviços legados. Sem novo import específico de plugin em `auth.py`. |
| **B — Plugin** | Email/Settings (`email_manager`, `settings`), Filer (`file_manager`), Support/Tickets (`support`); SQL/Ticker têm packages Core e não são importados pelo `auth.py` | Entregas Maily/Filer ligadas ao catálogo Core modular; registo operacional continua sob o bootstrap antigo e gates existentes. |
| **C — Adapter temporário** | `maily.legacy_host`, bridge `file_manager.py`, `core.legacy_adapters`, resolvers que delegam em `clients.py`/`support.py` | Preservados para compatibilidade; não são fontes de identidade, permissões ou registo paralelas. Devem desaparecer só depois da migração dos consumidores. |
| **D — Dependência histórica eliminável** | Imports concretos, registo duplicado de blueprints e chamadas `initialise()`/migrações feitas pelo bootstrap para módulos já migrados | Candidatos a remoção incremental após cobertura de rotas, lifecycle e paridade. Nenhum foi removido nesta missão. |

Além dos módulos da tabela, o relatório G34 observa imports de `hosting`, `activity`, `databases`, `servers`, `php_manager`, `resources` e `domain_manager`, mais Flask/Authlib, `socket`/`subprocess` e carregamento de configuração OAuth. Estes continuam necessários ao bootstrap legado e não foram movidos nem carregados pela factory modular.

Plano seguro pendente: extrair primeiro a resolução da identidade autenticada e as transições de sessão para interfaces host; instrumentar e testar rotação CSRF em login, logout, renovação e alteração de privilégios; depois adaptar o callback OAuth existente sem duplicar o fluxo, mantendo provider Google e regras de expiração/revogação no host. Até existir teste sintético do callback e revisão independente, não migrar o fluxo real nem ler ficheiros OAuth.

## Matriz de paridade

| Área | Bootstrap legado local | Bootstrap modular Core | Publicação operacional |
|---|---|---|---|
| Login/OAuth | **LEGADO** — fluxo Google permanece em `auth.py`; sintético existente testado | **AUSENTE** — recebe `IdentityService`; não possui login/OAuth | **NÃO VALIDADO** nesta missão |
| Sessões/CSRF | **LEGADO**; sessão Flask assinada e guardas existentes | **MIGRADO parcialmente** — guard Core, contrato lifecycle e adapter sintético; sem ciclo OAuth ligado | **NÃO VALIDADO** |
| Clientes, memberships e permissões | **LEGADO** em `clients.py` | **MIGRADO parcialmente** — portas/adapters delegam à autoridade legada; administração completa continua fora | **NÃO VALIDADO** |
| Alojamentos e associações | **LEGADO** em `hosting.py`/`clients.py` | **MIGRADO parcialmente** — resolver de contexto disponível; composição não migra catálogo/rotas | **NÃO VALIDADO** |
| Delegações/revogações | **LEGADO** em `clients.py`/`support.py` | **MIGRADO parcialmente** — revalidação em pedidos e cenários sintéticos; sem store Core separada | **NÃO VALIDADO** |
| Navegação geral | **LEGADO**; catálogo Dashboard existente | **AUSENTE parcialmente** — menus plugin/Core; restantes áreas não montadas | **NÃO VALIDADO** |
| Support/Tickets | **LEGADO** e funcional | **MIGRADO em laboratório** via Plugin Manager; isolamento/revogação testados | **NÃO VALIDADO** |
| Email/Settings | Rotas/fachadas legadas; operações dependem de gates | **MIGRADO como plugin**; ativação explícita, serviços injetados, operações reais bloqueadas | **NÃO VALIDADO** |
| Ficheiros | Bridge legada; adaptador operacional desligado | **MIGRADO como plugin**; leitura sem adapter fica indisponível; testes Linux pendentes | **NÃO VALIDADO** |
| Bases de dados | Inventário legado e SQL operacional sujeito a gates | **MIGRADO como plugin**; provider operacional desligado, rotas laboratoriais separadas | **NÃO VALIDADO** |
| Ticker/Tickets por email | Código legado/laboratorial sem transporte operacional ativado | **MIGRADO como plugin**; workers e transportes externos desligados | **NÃO VALIDADO** |
| Auditoria | Logs/tabelas por módulo | **MIGRADO parcialmente** — interface Core e sink SQLite de laboratório; `LegacyAudit` ainda logger | **NÃO VALIDADO** |
| Configuração | Bootstrap legado carrega config/OAuth | **MIGRADO parcialmente** — `CoreConfig` namespaced; segredos fornecidos pelo host; sem OAuth | **NÃO VALIDADO** |

As ativações explícitas usadas nos testes recebem serviços sintéticos. Presença/composição de código não equivale a uma funcionalidade operacional ligada.

## Testes e limites

- `dev/test.ps1`: **572 executados, 555 aprovados, 17 ignorados, zero falhas/erros**.
- Os 17 ignorados são 10 testes Filer que exigem Linux e 7 testes Email antigos suspensos para reconciliação; não contam como aprovados.
- O runner G9.3 usa Python 3.12 isolado, SQLite sob diretório temporário, bloqueia rede e processos externos. Não foram usados serviços, CTs, OAuth Google real ou credenciais operacionais.
- Os testes cobrem Core sem plugins, individuais, todos em conjunto, remoção/omissão, loaders ausentes/falhados, versão incompatível, CSRF, autorização, isolamento de capacidades, update independente de manifesto, C7.1-F2 sintético e bridge de endpoints Filer.
- `git diff --check` deve passar antes do commit final.

## Acoplamentos e próximos passos

1. Migrar grupos de rotas de `auth.py` para plugins/blueprints Core sem registos duplicados; manter a composição legada por omissão até haver matriz de cobertura.
2. Extrair OAuth e ciclo completo de sessão no host existente, preservando expiração, revogação e subject; provar callbacks com provider sintético.
3. Substituir adapters transitórios apenas quando testes demonstram semântica equivalente para memberships, permissões individuais, delegações e revogações.
4. Definir eventos/audit retention e integrar um `AuditSink` durável com armazenamento operacional após revisão de schema e segurança; o sink SQLite G35 é apenas lab.
5. Executar a bateria Linux Filer e rever independentemente a candidata G35.

**Conclusão:** Core modular e quatro plugins integrados; Dashboard parcialmente migrado; Dashboard desacoplado não concluído; paridade com publicação operacional não validada.
