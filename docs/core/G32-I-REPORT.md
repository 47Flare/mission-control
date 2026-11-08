# G32-I — Relatório de integração modular dos plugins

## Resultado

**Core modular funcional — CONFIRMADO em aplicações Flask sintéticas.** As fontes estáticas Filer, Maily, SQL-Eler e Ticker são descobertas por um único Plugin Manager e pela mesma factory lazy. Os quatro packages reais foram ativados individualmente e em conjunto; também foram exercidos ausência, desativação por configuração, incompatibilidade, falha de inicialização e atualização isolada de manifesto.

**Plugins integrados — CONFIRMADO no ambiente local de desenvolvimento.** Os quatro packages e os seus testes estão na worktree central. A aplicação de teste não usa credenciais, serviços ou dados reais. Maily depende de portas sintéticas injetadas; SQL-Eler só monta rotas quando recebe configuração e provider sintéticos; Filer fica sem adaptador operacional; Ticker e os seus workers/transporte ficam desligados por omissão.

**Dashboard legado desacoplado — NÃO CONFIRMADO; não foi migrado.** `auth.py` continua a importar módulos concretos, registar diretamente os seus blueprints e inicializar as respetivas tabelas. Não importa os quatro packages de plugin nem chama `create_core_app`; portanto, o Dashboard corrente não usa o novo composition root.

**Publicação operacional — NÃO ALTERADA.** Não houve acesso a CTs, serviços, bases reais, push ou publicação.

## Base e proveniência

- Base central inicial: `97f23b23d97e28b83693c7e27e9f00866647bad8` (`integration/bo-g4`).
- Filer: `7dc2b6863f5dcb8cc0fa171e946ab08e110e7743`; inclui a implementação Core v1.1 e os antecedentes `21ab2326` e `bbb0d7c5`.
- Maily: `045bfeaa8955a4b5a4434d5c15986d6d23f7c177`.
- SQL-Eler: `869b6bad61112c014b5cbbb6d957b54d5219e0c2`.
- Ticker: `7df4bf748e6e1e92164d23f5bc8601afd6824c1e`.
- Integração seletiva; não foi feito merge de qualquer branch de agente.
- O manifesto com 87 registos, IDs Git dos blobs de origem e SHA-256 de origem/destino está em `G32-I-integration-manifest.json`; validação final: 72 cópias exatas, 9 adaptações e 6 artefactos centrais novos, sem divergências de hash.

## Compatibilidade e mapa de dependências

| Plugin | Entrada e dependências atuais | Estado sob o Core |
| --- | --- | --- |
| Filer | `filer_plugin:create_plugin`; usa `file_service.py`, `file_paths.py`, autorização/contexto do Core e `CoreServices.plugin_ports['filer']` para o adaptador de leitura | Lifecycle e rotas Core carregam; sem porta, as rotas apresentam indisponibilidade. Leitura operacional, DynamicReader e escrita não são ativados. |
| Maily | `maily.plugin:create_plugin`; handlers e blueprints estão em `maily/email_manager.py` e `maily/settings.py`, copiados para o package; o host injeta o bundle em `plugin_ports['maily']` | Carrega com portas sintéticas. As blueprints são clonadas por instância para evitar estado de serviços preso à primeira aplicação. Templates continuam fornecidos pelo host Flask. Escritas Stalwart e diagnóstico permanecem fechados por omissão. |
| SQL-Eler | `plugins.sql_eler:create_plugin`; identidade/autorização/auditoria/secrets Core e `plugin_ports['sql-eler']` para o catálogo confiável e provider sintético | Manager carrega isoladamente. Provider por omissão é `disabled`; rotas só foram demonstradas com provider sintético explícito. MariaDB não foi ativada nem contactada. |
| Ticker | `ticker_gateway:create_plugin`; lifecycle Core e adapters opcionais próprios de Store, Core, Support e Maily | Carrega sem peers. Gateway, processamento automático, entrega, workers e transportes ficam desativados por omissão. |

O Core mantém autenticação/identidade, autorização de cada pedido plugin, contexto cliente/alojamento e CSRF. A autorização negada foi exercitada numa rota real Filer; um POST Maily sem token foi recusado pelo guard central. Os testes Core existentes demonstram também token válido, autorização e revogação. O Core não permite hot-disable após montagem: remoção ou atualização é feita criando uma nova aplicação sem o plugin, preservando a instância anterior até à substituição controlada.

Foi acrescentado `CoreServices.plugin_ports`, um ponto de extensão opcional e comum para portas funcionais confiáveis. É aditivo e não contém configuração do browser nem secrets. Esta clarificação está documentada no contrato v1.1; deve ser incluída na revisão independente do Seth antes de se tratar o contrato como congelado para distribuição.

## Registo, segurança e importação

- As quatro fontes e a allowlist são estáticas em `core/plugin_sources.py`; usam a mesma `lazy_module_factory`. Discovery não importou os packages quando nenhum plugin foi ativado.
- Todos os blueprints são registados através de `PluginContext`; não existem imports dos packages Filer, Maily, SQL-Eler ou Ticker em `auth.py`.
- CSRF e autorização são aplicados pelo guard Core às rotas plugin. Falha de inicialização Maily descartou o staging e não impediu o Ticker nem o endpoint de saúde do Core.
- Os testes não contactaram serviços externos. As ligações MariaDB, Stalwart, IMAP/SMTP e filesystem operacional não foram usadas.
- Travas verificadas por configuração: `OPERATIONAL_WRITES_ENABLED=False`, `TEST_WRITE_AUTHORIZED=False`, âmbito de escrita vazio, `MAIL_CONNECTION_TEST_ENABLED=False`, `FILES_READ_ADAPTER` sem configuração operacional, DynamicReader desligado, SQL e MariaDB desativados por omissão, Ticker, processamento, entrega e workers desativados por omissão.
- O ficheiro `auth.py` permanece o bootstrap em uso conhecido, com imports e registos legados. A factory Core não o substitui.

## Testes

- Suite central via `dev/test.ps1`: **543 executados, 526 aprovados, 17 ignorados, 0 falhas**.
- Testes direcionados Core/plugins: **105 aprovados, 0 falhas**. Cobrem as implementações reais e o manager comum, fontes individuais e composição conjunta, desativação/ausência, incompatibilidade, falha de init, autorização, CSRF, rotas SQL sintéticas e a rota Email Maily empacotada com host sintético.
- Os **17 testes ignorados** incluem os casos condicionados ao harness Filer/Linux. Não foram executados nesta missão; o harness continua pendente.
- Não foram executados migrations operacionais, testes MariaDB/Stalwart ou testes em CTs.

## Plano de migração do Dashboard

1. Extrair de `auth.py` um adapter de identidade/sessão/OAuth/CSRF que implemente as portas Core, sem alterar cookies, callbacks ou comportamento de sessão.
2. Criar inventário de endpoints e métodos atuais, incluindo blueprints legados, CSP, CSRF, autorização, delegações, inicializadores e migrations; fixar testes de paridade em fixtures sintéticas.
3. Envolver cada módulo legado num adapter de rotas que registe somente via `PluginContext`, começando por módulos sem dependências de sessão e preservando os nomes de endpoint ou equivalentes compatíveis.
4. Substituir os registos diretos e inicializações implícitas por composição explícita, com execução controlada dos inicializadores locais e idempotentes.
5. Comparar a aplicação antiga e a nova em testes de rotas, sessão, OAuth, autorização, CSRF e isolamento antes de retirar imports concretos do bootstrap.

Até essas etapas e respetiva revisão, não declarar o Dashboard modularizado. Os plugins atuais não são uma substituição do bootstrap.

## Pendências para revisão Seth

1. Rever a extensão aditiva `CoreServices.plugin_ports` e confirmar se permanece dentro da versão 1.1.0 ou exige nova versão de contrato.
2. Rever a permissão aplicada a nível de blueprint: os blueprints Email e Settings usam `email:manage` e `settings:manage` para todo o conjunto de rotas; confirmar a granularidade pretendida.
3. Aprovar o clone dos blueprints Maily e o acoplamento transitório aos módulos legados centrais.
4. Rever a política de atualização/remoção: substituição exige nova app, não hot-disable.
5. Manter Linux Filer pendente até o harness executar os testes ignorados.

## Conclusão

O **Core modular funcional** e o **carregamento dos quatro packages reais** estão demonstrados no ambiente sintético local. A integração não prova paridade funcional completa com a publicação, nem migração do Dashboard, nem disponibilidade operacional de qualquer módulo. A candidata fica pronta para auditoria independente, com os pontos acima como revisão obrigatória.
