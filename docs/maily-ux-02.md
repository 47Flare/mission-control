# MAILY-UX-02 — plano de integração

## Referências confirmadas

- Plugin Contract v1.0.
- Core API 1.1.0.
- Core DEV, release `atlas-global-preferences-notifications-f38a3ae`; composição ativa verificada em 29-11-2026, Maily 1.7.7 Desired/Applied e restantes sete plugins ativos.
- Core User Preferences v1: `window.AtlasPreferences` / `context.preferences`; idioma `auto`/`pt-PT`/`en`, tema `system`/`light`/`dark`.
- Customer Storage Accounting v1 e extensão de aprovação host-owned `maily.mailbox` / `core.customer_storage` publicada antes desta missão.
- Resource Registry v1 e `core.service_entitlements` para as associações e limites de email.

## Auditoria funcional de 1.7.7

- Stalwart: descoberta de sessão, inventários JMAP de domínios, contas, listas e endereços, leitura de quota/uso, estado, DNS/DKIM e diagnóstico DNS; operações de domínio e caixa são expostas apenas quando os gates e todas as autorizações Core permitem.
- Administração existente: associações/revogação explícitas de domínio e caixa; criação/alteração/eliminação autorizadas de domínio e caixa; quota e password; suspensão/reativação; aliases; consulta de listas (escrita sujeita a gates); DKIM e DNS apenas leitura. Passwords não são lidas nem apresentadas.
- Core: conta, identidade, permissões, serviços, Registry, limites e contexto são fornecidos pelas portas oficiais. Armazenamento Maily publica leituras por mailbox em `core.customer_storage`; o port publicado não oferece leitura do agregado/da quota global. A ficha de infraestrutura do Core é a fonte de verdade desse agregado.
- Mail Server: a rota antiga só apresenta estado da ligação e, quando configurado e autorizado, executa diagnóstico de conectividade/JMAP; não é dispatcher nem gestor de mensagens. Endpoint e chave já são administrados nas Core Plugin Settings de Maily, com chave no Secret Store. A rota Mail Server é uma vista de estado/teste, não uma cópia da configuração.
- Preferências: 1.7.7 ainda aceitava `?lang=` e gravava o cookie próprio `47flare_lang`, em divergência do contrato publicado. Em 1.8.0, os blueprints instalados recebem `context.preferences`; o render usa o idioma request-bound (`pt-PT`/`en`) e não lê query/cookie nem escreve um cookie de idioma. O tema e os controlos de preferência permanecem no Dashboard Shell Core.

## Implementação 1.8.0

Reorganizar apenas as vistas administrativas do Maily em três listas filtráveis — Clientes, Domínios e Caixas — e tornar o detalhe de domínio/caixa compacto. A projeção de listas é calculada em memória a partir da consulta JMAP existente, das associações explícitas privadas do Maily e das portas Core; não cria inventário persistente. Cliente → Domínio → Caixa mantém os filtros de conta/serviço.

A quota global/consumo agregado permanece consultada na ficha Core. A UI Maily mostrará o estado dessa medição apenas quando existir dado autorizado no fluxo atual; sem API de leitura contratada, apresenta link para a ficha Core e não estima ou duplica o agregado.

As vistas calculam em memória com associações explicitamente ativas no armazenamento privado Maily e `registry_state=active`; links revogados, divergentes ou recursos JMAP sem associação não são atribuídos a clientes nem somados em totais. Valores de uso/quota inválidos ou parciais permanecem indisponíveis. Os alertas mostram apenas limites excedidos e medições incompletas; não criam regras de enforcement.

O ecrã Superadmin foi reorganizado em listas compactas de Clientes, Domínios e Caixas. Cada vista aceita pesquisa e filtros relevantes; o contexto mantém navegação Cliente → Domínio → Caixa. O detalhe de domínio recolhe as ações de cada caixa. A apresentação mantém lado a lado utilização efetiva, quota atribuída, limite do serviço e alertas, sem tratar quota como consumo. O agregado global Core é encaminhado para a ficha de infraestrutura, pois Customer Storage Accounting v1 não fornece leitura desse agregado ao plugin.

A projeção de clientes é calculada em memória a partir da consulta JMAP, das associações explícitas privadas Maily e do estado ativo do Registry. Recursos remotos sem associação válida não são atribuídos nem incluídos nos totais. Valores de medição indisponíveis continuam desconhecidos, incluindo a distinção entre desconhecido e `0 B`. Nenhuma tabela/inventário persistente ou regra de enforcement foi adicionada.

Os blueprints Maily recebem `context.preferences` pelo bridge oficial do SDK. A linguagem PT-PT/EN é obtida do snapshot global request-bound; a UI deixou de usar `?lang=` ou cookie próprio. Tema, seletor e navegação continuam sob controlo do Dashboard Shell. O HTML usa os tokens do Shell e tabelas com scroll interno/adaptação mobile. O Mail Server continua como estado e diagnóstico de ligação: não é dispatcher de mensagens. Endpoint e segredo continuam administrados pelas Core Plugin Settings/Secret Store existentes; não foram migrados nem alterados.

### Verificação local

- `compileall` do pacote Maily: sucesso.
- 141 testes focados/regressão: sucesso; 7 ignorados pelo próprio conjunto. Inclui projeções e isolamento A/B, associações ativas/revogadas, utilização zero/desconhecida, limites, filtros/renderização, bridge de idioma, operações existentes, laboratório sintético, Customer Storage e catálogos.
- Wheel `47flare_maily_plugin-1.8.0-py3-none-any.whl`, manifesto 1.8.0, 53 ficheiros; SHA-256 `705996c16a3ca56e0c7cf7e1713e99dc499cd4f3d1c056d9a7032ecc73e6c848`.
- Correção de overflow mobile em 1.8.1: 141 testes focados/regressão passaram, 7 ignorados. Wheel `47flare_maily_plugin-1.8.1-py3-none-any.whl`, manifesto 1.8.1, wrapping responsivo incluído; SHA-256 `d3591faca8ed60b45d913279eba029b3a9a46963cb203c9d0b06e1f5d3d8f105`.
- Nenhuma escrita real no Stalwart ou modificação de domínios/caixas foi executada.
- Versão fonte: Maily 1.8.1, descendente do baseline 1.7.7.

### Publicação e estado DEV

- Commit fonte publicado por push normal na branch `feature/maily-ux-02`: `9ba79372a4edd4fdc91150eea92ca08206aaeba6`.
- Maily 1.8.0 foi instalado pelo executor host-owned oficial, predecessor 1.7.7. Backup: `/opt/47flare-core-standalone/backups/plugin-maily-20261129T090525Z`; 13 bases SQLite preservadas e rollback da venv anterior em `.../venv-previous`.
- O executor devolveu `installed`, versão 1.8.0 e `health=true`. A composição posterior confirma Desired=Applied para o Maily 1.8.0 e os outros sete plugins. Core e worker ativos, health público Core 200, proxy Gateway ativo e health Gateway 200.
- Durante a verificação posterior, o release apontado por `current` mudou de `atlas-mc-dashboard-hide-reference-22a8385` para `atlas-mc-permissions-ux-01-243a376` e a unit `47flare-application-gateway-host.service` apareceu inativa (saída de processo por SIGTERM); a unit proxy Gateway manteve-se ativa e os endpoints públicos permaneceram 200. Não foi reiniciada nem alterada por esta missão. O comando status estrito, que espera ambas as units de Gateway ativas, por isso não passou, embora os health checks e a composição tenham passado.
- Última leitura remota: release `atlas-mc-permissions-ux-01-2cfbf1a`, composição `095dd9d99cbc`; Maily 1.8.0 e restantes sete plugins Desired=Applied. Core/worker/proxy ativos, Gateway host inativo; health Core/Gateway 200.
- A validação visual autenticada mostrou as vistas Clientes/Domínios e detalhe do domínio. Em viewport mobile, o detalhe ainda tinha overflow por nomes/valores longos, apesar de a lista usar scroll interno.
- A correção está preparada em Maily 1.8.1 com wrapping e larguras limitadas; testes, wheel e push passaram. O preflight host-owned foi executado duas vezes e recusou com `predecessor_or_health_changed` antes do backup/instalação. A versão remota continua 1.8.0.
- Evidência sanitizada do preflight: Core, worker e proxy Gateway ativos; heartbeat `ok` com 1,9 s; Core e Gateway 200; predecessor 1.8.0. A unit Gateway host está inativa (`ExecMainStatus=15`, SIGTERM), embora o processo completo do executor a exija ativa. O status oficial estrito também falha por essa unit. Não se fez restart nem se alterou o Core; é necessária a recuperação/validação da unit pelo responsável do Core antes do deploy 1.8.1. Não contornar o preflight.
- A validação exata foi feita a viewport CSS 390×844 (DPR 1,5). Na 1.8.0, lista de caixas e detalhe de domínio tiveram `scrollWidth=clientWidth=380` dentro de viewport de 390 CSS px; sem overflow horizontal. A primeira medição configurou 390 pixels físicos, equivalentes a 260 CSS px no browser, e daí surgiu overflow abaixo do breakpoint solicitado. A 1.8.1 ainda contém wrapping defensivo para larguras muito estreitas, mas não foi instalada porque o preflight exige a unit Gateway host saudável.
- Na sessão autenticada do Chrome, `https://mc.47flare.com/dashboard/email` respondeu e mostrou o Shell oficial, inventário disponível, pesquisa/filtro com um resultado de laboratório e navegação para detalhe de domínio/caixa. O URL `https://core.47flare.com/dashboard/email` devolveu 401; não houve tentativa de contornar a autenticação. PT-PT, EN, claro, escuro e seguir sistema foram alternados pelos controlos globais do Shell; as preferências originais (EN + sistema/escuro) foram restauradas. O dock e a pesquisa global permaneceram visíveis em mobile.
- Assim, o critério funcional/visual pedido para 390×844 foi cumprido pela 1.8.0 instalada. A 1.8.1 permanece candidata publicada para wrapping adicional em larguras inferiores, dependente da recuperação da unit Gateway host antes de um novo deploy.
- Nenhuma caixa ou domínio real foi modificado; o detalhe aberto durante a validação foi o domínio de laboratório.

Nenhuma alteração do Core, permissões, associações, configuração Stalwart ou dados comerciais foi feita.
