# Mission Control — Administração simplificada

**Release DEV:** `atlas-mc-admin-usability-aa50ab8`  
**Branch:** `feature/mc-admin-usability-deploy`  
**Código:** `aa50ab8227718da12eff4772752ba7d8ce0fe260`  
**Base ativa anterior:** `atlas-sftp-host-02-5f9b9bf`

## Integração

A candidata foi clonada no host a partir da release ativa; não substituiu o Core
por uma branch antiga. O overlay continha exatamente os quatro ficheiros de
runtime seguintes. A comparação recursiva da aplicação confirmou que nenhum
outro ficheiro de runtime mudou:

- `core/phase_b_routes.py` — agrupamento e descrição de permissões por módulo;
  corrigido também o tratamento de registos de plugin em `_service_owner`, que
  recebia dicionários e podia falhar ao abrir o catálogo de serviços.
- `static/core_customers.js` — comportamento da área de criação e seleção de
  serviços sintéticos explicitamente identificados.
- `templates/core_customers.html` — opções fundamentais fora dos extras,
  acessos agrupados e explicados, controlos avançados recolhidos e criação de
  cliente existente.
- `templates/core_packages.html` — módulos e permissões explicados, opções
  técnicas/limites avançados recolhidos e criação/associação de pacotes mantida.

O quinto ficheiro de Seth, `tests/test_mc_admin_usability_02.py`, e os testes
associados estão no commit. Não houve alteração a autenticação Google,
Dashboard Shell, políticas/configuração do Gateway, serviços SFTP ou
composição de plugins. O ficheiro privado `plugins.json` manteve SHA-256
`e65df854bc320a8671a9f37cace6d74cb9a91fce72f49d76c27838f2bb388c08`; o
`application-gateway.json` manteve
`b96eb6247d001a06b1b9b53f6e18886a28e502a0a3087939c7534c5d226c23ca`.

O overlay transferido para staging teve SHA-256
`d48ea9b45a534278513c1e396745357793d1bcf65e3b92949cb8f1f9b1cfcd49`.
O manifesto da release regista os hashes individuais dos quatro ficheiros,
commit e base.

## Testes e validação

- 30 testes focados passaram, abrangendo a nova interface, administração,
  criação atómica de cliente, criação/edição de pacote, permissões, serviços e
  rejeição de caminhos de plugin não autorizados.
- `py_compile`, `node --check`, parsing Jinja das duas templates e
  `git diff --check` passaram.
- Na execução combinada mais ampla permaneceram dois erros de fixture CSRF
  (`KeyError: 'csrf'`) já reproduzíveis na base anterior equivalente; não são
  regressões desta alteração.
- Dashboard autenticado: clientes renderiza a composição e os acessos por
  módulo, descrições e ajuda; pacotes mostra a oferta, acessos e opções
  avançadas recolhidas. As opções fundamentais não são listadas como extras e
  não reaparecem os rótulos repetidos «Funcionalidade adicional».
- A interface mantém os formulários de criação de cliente e de pacote. A
  submissão real não foi usada para criar registos de validação; os caminhos
  POST e a operação atómica são cobertos pelos testes focados.

## Estado depois da publicação

- `/opt/47flare-core-standalone/current` aponta para
  `releases/atlas-mc-admin-usability-aa50ab8`.
- Core e worker: `active`; health HTTPS em `mc.47flare.com` e
  `core.47flare.com`: HTTP 200.
- Health sintético do Gateway `/application-gateway/demo/health`: HTTP 200.
- Heartbeat do worker: `ok`, última atividade `2026-11-27 22:39:58 UTC`.
- Plugins Desired=Applied=Active na composição `c4a7007dfe9b`:
  Backup Manager 1.2.1, Core2 Reference 1.0.0, Domain Watcher 0.2.5,
  Maily 1.7.3, Servers Manager 1.5.7, SFTP Manager 0.3.0,
  SQL Manager 0.7.16 e Ticker 1.4.3.
- O Gateway proxy está ativo. A unidade host mTLS estava `inactive` antes da
  publicação e permaneceu nesse estado; não foi iniciada nem alterada nesta
  missão.

## Backup e rollback

Antes da promoção foram criadas oito cópias SQLite pela API Online Backup,
em `/opt/47flare-core-standalone/private-backups/mc-admin-usability-aa50ab8-20261127T222846Z`.
Todas passaram `integrity_check=ok` e `foreign_key_check=0`; diretório privado
0700 e ficheiros 0600, propriedade `flarecore`. Os dados operacionais não
foram restaurados nem alterados.

`/opt/47flare-core-standalone/current-rollback-atlas-mc-admin-usability-aa50ab8`
aponta para a release íntegra anterior `atlas-sftp-host-02-5f9b9bf`. Para
reverter o código, repor atomicamente `current` nesse destino e reiniciar
apenas `47flare-core-standalone.service` e
`47flare-core-plugin-worker.service`. Manter a SQLite atual; não restaurar o
backup salvo se surgir uma necessidade específica de integridade de dados.
