# Maily: compatibilidade Stalwart e contratos Core

Verificação documental iniciada e reconfirmada em 13-11-2026.
A versão estável mais recente publicada no [repositório oficial de releases]
(https://github.com/stalwartlabs/stalwart/releases) continua a ser
**Stalwart 1.1.0**, lançada em 09-11-2026. A [API de gestão documentada]
(https://www.stalw.art/docs/management/) para a série 1.x é JMAP em `/jmap/`,
com capacidade `urn:stalwart:jmap`; os antigos endpoints `/api/principal` e
`/api/dns/records/...` não são a interface documentada atual.

## Compatibilidade e edição gratuita

| Capacidade | API documentada | Edição gratuita | Estado Maily |
|---|---|---|---|
| Descoberta e autenticação administrativa | `GET /jmap/session`, bearer API key ou OAuth access token | Sim | Implementada no adaptador de leitura; precisa de ensaio em servidor 1.x |
| Domínios | `x:Domain/query`, `x:Domain/get`, `x:Domain/set` | Sim, salvo campos marcados Enterprise | Leitura, criação, activação/desactivação e remoção JMAP com journal/rotas superadmin; domínio criado fica sem cliente até atribuição explícita no Core. Remoção exige domínio sem atribuição nem dependências e confirmação digitada; fixtures apenas |
| Contas e quotas | `x:Account/query`, `x:Account/get`, `x:Account/set`; `quotas.maxDiskQuota`, `usedDiskQuota` | Sim | Leitura; criação User com credencial/quota por rota admin ou cliente autorizada, journal idempotente e relida antes da associação; alteração de quota e eliminação condicionada a zero utilização; flags fechadas, fixtures apenas |
| Suspensão | Bloquear `authenticate`, `emailReceive` e `emailSend` conforme o modo `Inherit`/`Merge`/`Replace` | Sim | Leitura distingue suspensão completa, restrição parcial e permissões herdadas desconhecidas; escrita JMAP respeita `Inherit`/`Merge`/`Replace`, sem ensaio real |
| Aliases | `Account.aliases` | Sim | Leitura e primitiva JMAP de adicionar/remover com resolução do domínio e verificação de proprietário; fixtures apenas |
| Mailing lists | `x:MailingList/query`, `get`, `set` | Sim; `memberTenantId` é Enterprise | Catálogo e gestão superadmin de criação, substituição de destinatários e remoção; confirmação por leitura e journal sem endereços de membros; fixtures apenas. O objeto não documenta estado `enable`, pelo que o Maily não o inventa |
| Estado básico | `/healthz/live`, `/healthz/ready`; sessão JMAP | Sim | Diagnóstico opt-in usa `/healthz/ready` por código HTTP, capacidades JMAP e consulta de domínios; só fixtures, sem ensaio real |
| Zona DNS proposta pelo servidor | Campo `Domain.dnsZoneFile` | Sim | Adaptador expõe o texto da zona, sem o apresentar como DNS publicado/verificado |
| Logs | JMAP `Log` se houver tracer de log configurado | Sim | Não implementado |
| Métricas e histórico de entrega armazenados | `Metric` e `Trace` / stores de telemetria | Enterprise | Excluído do MVP gratuito |
| Tenants e isolamento nativo multi-tenant | objetos/permissões `Tenant` | Enterprise | Excluído; o isolamento entre clientes continua a ser responsabilidade e bloqueio do Core/Maily |
| SCIM | `/scim/v2/` | Enterprise | Excluído |

Uma API key é um segredo bearer `API_...` e herda as permissões do dono,
podendo ser restringida. O privilégio mínimo deve ser configurado no Stalwart;
Maily nunca deve apresentar nem registar a chave. Uma credencial sem
`sysDomainQuery/Get` ou `sysAccountQuery/Get` não é uma ligação administrativa
válida para as vistas correspondentes.

O catálogo de listas precisa de `sysMailingListQuery/Get`. A gestão exige,
separadamente, `sysMailingListCreate`, `sysMailingListUpdate` e
`sysMailingListDestroy`; concede só as permissões de escrita necessárias ao
papel administrativo que vai usar o Maily.

Não se deve inferir a edição/licença apenas das capacidades JMAP anunciadas.
Campos e operações marcados Enterprise devem continuar ausentes do MVP, ainda
que a resposta do servidor inclua extensões futuras.

## Laboratório e produção

O estado conhecido anteriormente para CT 202 era 0.16.27 e para CT 200 era
0.15.5. A consulta apenas de leitura `pct status 202` ao node1 devolveu que
`nodes/node1/lxc/202.conf` não existe. Não foi feita qualquer ligação a CT 200
nem ao serviço Stalwart de CT 202. Como o Stalwart 1.0.0 introduziu um novo
layout de base de dados que **não**
permite atualização em linha desde 0.16.x, o laboratório 0.16.27 não valida a
compatibilidade 1.1.0. É necessária uma instância descartável 1.1.0 para
testes de escrita e uma estratégia de migração separada; CT 200 permanece fora
do âmbito. Não existe Docker CLI local e WSL devolveu `Wsl/E_ACCESSDENIED`; não
foi criado outro serviço em node1.

Foi obtido o binário oficial Windows x86_64 do release 1.1.0 e verificado pelo
SHA-256 publicado pelo GitHub (`26f0373e8206cbd9bd9d3ad1bdef4cf25897850e3093c6591c8c65fe61cead91`);
`stalwart.exe --help` identificou a versão 1.1.0. O artefacto local está em
`devdata/stalwart-1.1.0-lab/` e é ignorado pelo Git. O servidor não foi iniciado:
em bootstrap/recovery, o listener HTTP de setup liga a todas as interfaces e a
consulta à firewall do Windows falhou com acesso CIM indisponível. Sem provar o
bloqueio de entrada, iniciar esse listener exporia a administração fora do
loopback. A criação de uma regra temporária de bloqueio, limitada ao executável
do laboratório e à porta TCP 58823, também recebeu `Acesso negado`; nenhuma
regra foi criada. Assim, não há ensaio JMAP real nem mudança de rede/serviço.
Para desbloquear o ensaio, o operador pode executar em PowerShell elevado, a
partir da raiz da worktree:

```powershell
$labExe = (Resolve-Path 'devdata\stalwart-1.1.0-lab\bin\stalwart.exe').Path
New-NetFirewallRule -DisplayName 'Codex Maily Stalwart Lab Inbound Block' `
  -Name 'Codex-Maily-Stalwart-Lab-58823-Block' -Direction Inbound -Action Block `
  -Protocol TCP -LocalPort 58823 -Program $labExe -Profile Any
```

Depois de concluídos os ensaios e parado o processo, remover a regra temporária:

```powershell
Remove-NetFirewallRule -Name 'Codex-Maily-Stalwart-Lab-58823-Block'
```

Os testes adicionados usam respostas JMAP artificiais e confirmam serialização,
projeção de campos, paginação e falha fechada. Não são testes de rede nem
validam o comportamento de um servidor Stalwart real.

O diagnóstico administrativo permanece desligado por omissão. Quando o host
injeta a opção booleana e o adaptador, o POST protegido por autorização e CSRF
consulta prontidão, enumera até 32 identificadores de capacidade e verifica
acesso de leitura a domínios. A auditoria regista apenas o resultado e esses
identificadores; não guarda corpos HTTP, nomes de domínios nem credenciais.
O endpoint configurável continua limitado aos hosts autorizados conhecidos
pela composição actual. A gestão de vários servidores só deve ser aberta com
uma porta Core de inventário de endpoints e egress/SSRF que mantenha validação
de destino na resolução e na ligação. O mesmo validador agora canonicaliza a
origem usada pelo adaptador e pela página de definições, e rejeita credenciais,
query, fragmento, caminhos, portas fora de 443 e hosts não autorizados. Os
testes são fixtures: não resolvem DNS, não pinam endereços e não demonstram
resistência a DNS rebinding.

A projeção de suspensão exige os três bloqueios descritos na documentação
Stalwart para caracterizar uma conta como totalmente suspensa. Um único bloqueio
é apresentado como restrição parcial; no modo `Inherit`, a ausência de bloqueios
locais não prova as permissões efetivas herdadas, por isso o estado é desconhecido.
O catálogo normal de listas usa apenas `MailingList/query/get` para identidade,
descrição e aliases; não pede `recipients` nem projeta um estado `enable`, que
não aparece na referência atual do objeto MailingList. A vista de gestão,
disponível apenas a Superadmin quando as duas flags de escrita estão ligadas,
pede os destinatários e permite criar listas, substituir o conjunto completo
de endereços e remover uma lista após confirmação digitada. O journal guarda o
hash da intenção, nunca o conjunto de destinatários; auditoria guarda apenas a
ação e a contagem. Não são expostos a clientes até existir no Core uma
associação/grant explícita por lista. Os writes continuam fechados por omissão
e não foram ensaiados num servidor real.

## Verificação executada

- A wheel `47flare-maily-plugin 1.3.0` foi construída sem rede com
  `setuptools==84.2.1`, `wheel==0.48.0` e `SOURCE_DATE_EPOCH=1704067200`.
- A wheel foi instalada na venv temporária `devdata/plugin-test-venv` sem índice
  nem dependências adicionais; `pip check` e a importação isolada do entry point
  passaram. A wheel anterior também passou pelo verificador Core de entry point/
  RECORD após retirar o checkout Core do caminho de importação. A wheel actual,
  com o schema de configuração namespaced, passou novamente `pip check` e a
  importação isolada do entry point. A wheel mais recente, com as traduções
  server-rendered, passou também `pip check` e renderização isolada em inglês; o
  pacote inclui os oito templates Maily. SHA-256: `a10ea3ab678fdd32ddc62d2b1ff0ab937ffe9097c697746bff668c316c792311`.
- A camada de apresentação resolve `?lang=pt|en`, cookie `47flare_lang` e
  `Accept-Language`, persiste escolhas explícitas e partilha as preferências de
  idioma/tema do Core, com fallback para `prefers-color-scheme`; não herda a dock
  global. As vistas administrativas,
  de cliente, definições, erro e laboratório apresentam texto em PT/EN no
  servidor. Conteúdo fornecido dinamicamente pelo Stalwart e identificadores de
  operações/auditoria permanecem na forma recebida.
- Testes focados de Maily, adaptador JMAP, catálogo Core, permissões/CSRF e
  integração entre módulos: **64 passaram, 7 ignorados**.
- Após acrescentar o diagnóstico de prontidão JMAP e a apresentação limitada
  das capacidades, os grupos `test_stalwart_jmap`, `test_settings_mail` e
  `test_maily_plugin` passaram: **38 testes**.
- A validação combinada mais recente dos seis grupos focados (`test_stalwart_jmap`,
  `test_settings_mail`, `test_maily_plugin`, `test_core_plugin_catalog`,
  `test_email_manager` e `test_cross_module_transfer`) passou: **67 testes, 7
  ignorados, 33 subtestes**. O ambiente foi ajustado para não carregar uma wheel
  Maily instalada ao mesmo tempo que o source tree, evitando a recusa de
  proveniência do catálogo Core.
- Ensaio adicional isolado contra `feature/atlas-plugin-settings-contract`
  (`ea7a5b2086b64e8524b3e8ab64587c581dfcc35e`): manifesto aceite, ativação por
  `PluginManager` e leitura de valores/segredo cifrado via vista scoped passaram;
  foram usados apenas fixtures e store SQLite descartável em `devdata`. A
  verificação foi repetida em 13-11-2026 e voltou a passar. Um teste Maily
  adicional também constrói o adaptador dentro de um pedido e confirma que este
  consome URL e chave da vista scoped injetada; não faz chamadas de rede.
- Validação focada mais recente em 13-11-2026, após ligar a rota real de criação
  de caixas a um journal remoto separado: **137 passaram, 7 ignorados e 23
  subtestes** nos grupos `test_mail_stalwart_engine`,
  `test_mail_authorization_revocation`, `test_cross_module_transfer`,
  `test_email_lab_routes`, `test_email_manager`, `test_stalwart_write`,
  `test_stalwart_jmap`, `test_maily_plugin` e `test_settings_mail`. A criação
  verifica o ID opaco, email e quota por leitura antes da associação local;
  os testes não contactam Stalwart.
- A gestão de listas foi ligada ao objeto gratuito `MailingList`: criação,
  substituição de destinatários, remoção com confirmação digitada, journal de
  hash e replay por leitura. A referência oficial não define `enable` no objeto;
  o adaptador deixou de inferir esse estado. Validação focada em 13-11-2026 nos
  grupos `test_email_manager`, `test_stalwart_jmap`, `test_stalwart_write`,
  `test_mail_stalwart_engine`, `test_mail_authorization_revocation` e
  `test_maily_plugin`: **125 passaram, 7 ignorados e 12 subtestes**. São fixtures;
  nenhuma chamada foi feita a Stalwart.
- Execução combinada em ambiente sem instalação da wheel, para não duplicar o
  package importável e o source tree, cobrindo os nove grupos Maily/Core focados
  mais `test_core_plugin_catalog` e `test_plugin_source_catalog`:
  **168 passaram, 7 ignorados e 39 subtestes**. A ativação e as políticas das
  rotas modulares passaram; este ensaio não valida migrations do host nem usa
  Stalwart real.
- Após ligar activação/desactivação e remoção do domínio a rotas modulares e
  journals separados, a bateria focada nos grupos `test_mail_stalwart_engine`,
  `test_email_manager`,
  `test_stalwart_write`, `test_stalwart_jmap`, `test_maily_plugin`,
  `test_core_plugin_catalog` e `test_plugin_source_catalog` executaram **152
  testes com sucesso e 7 ignorados**. Inclui controlo de estado, bloqueio por
  dependências e reconciliação de remoção sem reenvio; são fixtures, sem
  chamadas ao Stalwart.
- Validação combinada em 13-11-2026 dos grupos `test_mail_stalwart_engine`,
  `test_email_manager`, `test_stalwart_write`, `test_stalwart_jmap`,
  `test_maily_plugin`, `test_settings_mail`, `test_core_plugin_catalog`,
  `test_plugin_source_catalog` e `test_core2_phase_b`: **173 passaram e 7 foram
  ignorados**. Inclui
  allowlist/canonicalização do endpoint, SNI para o IP privado e apresentação
  da presença de credencial sem classificar incorretamente o armazenamento
  scoped do Core; um teste de pedido comprova que o adaptador lê URL e segredo
  da vista scoped injetada. A suite não faz testes de rede nem chamadas ao
  Stalwart. O wheel reconstruído inclui os oito templates e o manifesto passou
  a declarar apenas `email-domain-catalogue` e `mailbox-catalogue`.
- Registo histórico de uma execução completa anterior do checkout (1082 testes):
  a suite não ficou verde, com falhas Core relacionadas com classificação G47,
  expectativa de compatibilidade do catálogo e renderização do Dashboard. Essa
  execução antecede a validação combinada atual. Os testes atuais
  `test_core_plugin_catalog`, `test_plugin_source_catalog` e `test_maily_plugin`
  passaram em source-only; a suite completa não foi repetida nesta atualização.

## Core e integração declarativa

O plugin declara staged lifecycle, permissões por blueprint e navegação PT/EN.
Foi seguido o guia oficial [`docs/core/PLUGIN_AGENT_START_HERE.md`](https://github.com/47Flare/mission-control/blob/feature/atlas-plugin-standalone/docs/core/PLUGIN_AGENT_START_HERE.md)
e a linha validada `feature/atlas-plugin-standalone` (guia acrescentado em
`ed12dc4795021a3373dc4861a5a9892969eb3ea7`; o guia identifica `8e464ff0` como
commit original do exercício standalone). A linha divergente
`feature/atlas-core2-consolidation` não foi usada como base para a branch de
entrega.

O contrato usado na base desta branch fornece `CoreConfig`, `SecretProvider`,
`AuditSink`, autorização, contexto de cliente/alojamento, `PluginContext`,
`plugin_ports` e metadata de configuração, mas não liga a configuração
persistida ao runtime do Maily. Para acompanhar a evolução do Atlas, o manifesto
agora usa o schema declarativo namespaced (`maily.stalwart.api_url`,
`maily.stalwart.api_key` e `maily.mail.connection_test_enabled`) e o plugin
prefere a vista isolada `context.settings` quando o host a injeta. Mantém
compatibilidade com `CoreConfig` e `SecretProvider` do contrato anterior; se a
vista isolada existir, nunca procura segredos no provider não scoped.

A branch Atlas `feature/atlas-plugin-settings-contract`, commit
`ea7a5b2086b64e8524b3e8ab64587c581dfcc35e`, já define `PluginConfigurationProvider`,
valida schemas e injeta uma vista por plugin. A adaptação Maily é coberta por
fixtures sintéticas. Foi também executado um ensaio de composição com o código
real dessa branch Core: `manifest_from_mapping` validou o manifesto, o
`PluginManager` ativou o Maily e `SQLitePluginConfigurationStore` cifrou e
devolveu settings e segredo através da vista scoped. O ensaio não fez pedidos de
rede nem usou o host/standalone ativo. O checkout Core usado na bateria normal
Maily ainda não tem `context.settings`, e a composição operacional/administrativa
que integrar a nova porta continua por validar. `ai_actions` continua metadata
sem execução Kiki. A mesma branch Atlas contém as vistas Core genéricas
`GET/POST /dashboard/admin/plugins/<plugin_id>/settings`, protegidas por
Superadmin e CSRF, que persistem pelo schema declarado; não é necessário criar
uma rota de configuração paralela no Maily. Falta validar a composição do host
que exponha essas vistas e injete o store no Mission Control usado em DEV. O
ensaio reproduzível `tests/core_contract/check_maily_atlas_settings.py`, contra
o checkout Atlas indicado acima e um SQLite temporário, verificou GET/POST,
rejeição de CSRF, persistência cifrada, não exposição da chave e leitura da
configuração resultante pelo adaptador Stalwart. Também verifica o catálogo de
features de pacote e confirma que as permissões `settings:*` ainda surgem como
opções de pacote. Não usa o host Mission Control nem faz pedidos de rede.

As páginas Maily ainda não herdam o shell visual global: `maily/client_base.html`
é um documento HTML completo e não inclui a dock global. Embora use o mesmo
`/dashboard/preferences.js` e as mesmas preferências locais de idioma/tema, isso
não equivale a integrar a navegação global. O Core expõe actualmente a página
completa `dashboard_modular.html`, sem template-base ou API de composição para
conteúdo de rotas de plugins. Não se deve duplicar a dock no Maily. A integração
visual end-to-end no host DEV permanece por validar.

O catálogo `core.plugin_sources._CATALOG` é uma allowlist fixa em código Core.
O Maily já consta dela, mas o registo de qualquer plugin novo continua a exigir
alteração do Core ou configuração explícita do host. Além disso, o teste
`test_plugin_source_catalog` fixa a versão Maily em 1.1.0; a versão declarada
1.3.0 faz esse teste falhar até o Core validar compatibilidade por intervalo ou
ler a versão esperada de forma dinâmica. Isto é uma lacuna de manutenção do
contrato, não uma incompatibilidade de runtime observada.

O loader instalado também recusa um package quando encontra outro módulo
`maily` no checkout Core em `sys.path`. A instalação da wheel foi reconhecida e
carregada pelo verificador após retirar o checkout do caminho de importação; com
o checkout Core e a wheel simultaneamente no caminho, o catálogo omitiu Maily
por duplicação/shadowing. O host tem de definir como distribuições instaladas
coexistem com o source tree confiável do mesmo plugin sem enfraquecer a
verificação de origem.

Lacunas a encaminhar para Atlas (genéricas para plugins que integram serviços
externos):

1. Porta genérica de inventário/associação de endpoints de serviços externos,
   com autorização de criação e resolução/pinning de destino no backend e
   política SSRF/egress. O adaptador Maily mantém a allowlist dos hosts
   conhecidos do 47Flare; validar DNS antes do pedido não evita DNS rebinding.
   Sem o contrato Core, não é seguro permitir destinos arbitrários nem vários
   servidores definidos por um plugin.
2. Adotar a branch/contrato de configuração declarativa do Atlas na composição
   host que integrar o Maily e validar leitura runtime dos valores e segredos
   namespaced após gravação pela UI Core. A porta e o schema genérico já existem
   em `feature/atlas-plugin-settings-contract`; falta provar esta integração
   Maily no host.
3. Resolver host-owned registável para `email_domain`, para que associação de
   serviço `email` e grants `email:view`/`email:manage` possam ser delimitados a
   domínios e validados pelo Core em cada pedido. Hoje a associação de domínio
   continua no port de alojamento Maily; por isso Maily declara o service type
   `email`, mas ainda não declara service entitlements que o Core não consiga
   resolver.
4. Contrato genérico de descoberta e invocação de ações de plugins por
   assistentes, com permissionamento, escopo de cliente, confirmação de ações
   destrutivas e auditoria.
5. Serviço/adapter Core para a composição e exposição versionada de APIs
   públicas entre plugins, sem imports cruzados.
6. Desacoplar a composição Flask legado do módulo `maily.legacy_host`: ao
   remover esse módulo num ensaio, a inicialização da composição do Core falha
   antes de os restantes testes arrancarem. A composição modular usa as portas
   injetadas; a ponte legada actual é apenas compatibilidade para esse host.
7. Definir um layout/loader suportado para desenvolver a partir do source tree
   e também instalar a wheel do mesmo plugin no ambiente Core sem disparar a
   recusa de package duplicado.
8. Classificar permissões declaradas como administrativas ou atribuíveis a
   clientes antes de as publicar no catálogo de pacotes. Na branch Atlas
   `feature/atlas-plugin-settings-contract`, `core.phase_b_routes._catalog`
   transforma todas as permissões do manifesto em capacidades selecionáveis;
   isto inclui `settings:infrastructure-view/manage`, apesar de as rotas Maily
   correspondentes exigirem Superadmin. Não há escalada observada: as próprias
   rotas mantêm a verificação de Superadmin. A listagem como entitlement de
   pacote é, porém, enganadora e deve ser filtrada/classificada pelo Core. O
   Maily mantém as permissões para registo das rotas, mas limita as `features`
   do manifesto aos catálogos de leitura acessíveis a clientes. O Core precisa
   de metadados de audiência reutilizáveis para esta distinção.
9. Expor um contrato genérico de página/fragmento para plugins, com layout-base
   renderizado pelo Core que mantenha a dock, navegação, idioma, tema e contexto
   de autorização. O plugin deve poder fornecer conteúdo para o corpo da página
   sem emitir um segundo documento HTML nem copiar a navegação do host. O actual
   `dashboard_modular.html` é uma página completa, não um layout extensível;
   templates Maily confirmam que as rotas funcionam, mas não que a navegação
   global persista ao entrar numa página do plugin.

O Maily mantém as escritas reais bloqueadas. `JmapWriteAdapter` implementa
criação, activação/desactivação e remoção de domínios; também implementa operações de
contas, quota, alias, suspensão/reactivação, password e eliminação condicionada.
As mutações activas têm validação de identidade, confirmação por leitura e
journal idempotente; replays incertos apenas reconciliam, sem reenviar a escrita.
O journal preserva IDs JMAP opacos como texto. A rota de criação mantém o domínio
sem associação de cliente até atribuição explícita pelo Core. O reset não guarda
a password e distingue aceitação JMAP de teste de autenticação. A remoção de
domínio tem confirmação digitada, bloqueio para atribuições Core/locais e
dependências remotas, journal próprio, limpeza do catálogo local sem dono e
reconciliação por leitura de ausência, sem reenvio. O controlo só aparece quando
o inventário de contas e listas confirma vazio. Estes fluxos têm fixtures, mas
nenhuma escrita foi ensaiada numa instância descartável 1.1.0.
`JMAP_WRITE_ENABLED` e
`OPERATIONAL_WRITES_ENABLED` mantêm-se falsos. O transporte antigo
`/api/principal` é legado, incompatível com a API corrente e não deve ser usado.

Lacunas Core ainda relevantes: endpoint/egress seguro para múltiplos servidores,
entitlements `email_domain` resolvidos pelo Core, integração runtime da vista
de configuração scoped no host DEV, layout partilhado para páginas de plugins e
owner/contrato de migrations para o schema do plugin no Core modular. O journal remoto usa `EmailRepositoryPort`, mas a
criação do respetivo schema permanece no inicializador legacy; não é executada
por `CoreMailyPlugin.initialize`, conforme o contrato Core. As rotas de criação
de caixas admin/cliente e de quota, alias, suspensão e eliminação permanecem
fechadas pelas duas flags. A criação de caixa relê a identidade e só associa ao
cliente se a atribuição e autorização Core continuarem válidas. As operações
usam journals Maily próprios, com chave por actor, fingerprint da intenção e
reconciliação por leitura; replay pendente não reenfileira a escrita. As
passwords de criação/reset não são guardadas. Estes fluxos têm testes
sintéticos, sem confirmação real numa instância 1.1.0.
Nenhuma flag foi activada nesta entrega.

### Contrato de schema necessário no Core

O ciclo modular não tem actualmente uma porta para declarar e aplicar schema
versionado de plugins. A inicialização legacy do Maily cria tabelas de catálogo,
auditoria, configuração e journals; também contém alterações aditivas para
estruturas já existentes. `CoreMailyPlugin.initialize` não deve executar esse
DDL implicitamente: inicialização de plugin não é uma fronteira de migração nem
oferece garantia documentada de transação, ordenação, repetição ou rollback.
`resources.migrations_on_initialize` mantém-se `false`.

Contrato proposto para o Core, antes de montar Maily modularmente:

1. O manifesto declara migrações imutáveis, ordenadas e versionadas, com caminho
   dentro do pacote e checksum; a descoberta/validação do pacote não as executa.
2. Um runner pertencente ao host aplica explicitamente migrações pendentes numa
   operação administrativa de instalação/upgrade, valida checksum e pré-condições,
   regista versão aplicada e resultado, e define a transação/backup e recuperação
   adequados ao backend de repositório.
3. O plugin recebe do host uma porta só de leitura para consultar versão/capacidades
   do schema. O host só activa as rotas após confirmar o schema mínimo; faltas ou
   checksums divergentes falham de forma fechada e observável.
4. Migrações não são executadas por `initialize`, requests, workers ou descoberta
   do catálogo. O owner do schema coordena alterações concorrentes e a compatibilidade
   entre versões do plugin e do Core.

Até existir este contrato e uma migração revista para os schemas legacy existentes,
a integração modular pode validar importação, registo e rotas com fixtures, mas não
deve ser tratada como instalação pronta num host Core com base de dados persistente.

## Fontes primárias consultadas

- [Releases oficiais Stalwart](https://github.com/stalwartlabs/stalwart/releases)
- [Visão geral da API de gestão](https://www.stalw.art/docs/management/)
- [API HTTP e endpoints](https://www.stalw.art/docs/http/)
- [Sessão e JMAP](https://www.stalw.art/docs/http/jmap/)
- [Referência JMAP de Account](https://www.stalw.art/docs/ref/object/account/)
- [Referência JMAP de Domain](https://www.stalw.art/docs/ref/object/domain/)
- [Referência JMAP de MailingList](https://www.stalw.art/docs/ref/object/mailing-list/)
- [Gestão e destinatários de listas](https://stalw.art/docs/email/management/mailing-lists/)
- [Operações administrativas de contas](https://stalw.art/docs/auth/accounts/manage/)
- [Credenciais e passwords](https://stalw.art/docs/auth/authentication/password/)
- [API keys](https://www.stalw.art/docs/auth/authentication/api-key/)
- [Permissões](https://www.stalw.art/docs/auth/authorization/permissions/)
- [Telemetria armazenada](https://www.stalw.art/docs/telemetry/management/)
- [Tenants](https://www.stalw.art/docs/auth/authorization/tenants/)
- [Guia de actualização](https://www.stalw.art/docs/install/upgrade/)
- [Migração de 0.16 para 1.x](https://www.stalw.art/docs/migration/upgrade-0-16/)
- [Instalação Windows](https://www.stalw.art/docs/install/platform/windows/)
- [Listeners e endereços bind](https://www.stalw.art/docs/server/listener/)
- [Deploy declarativo e modo recovery](https://www.stalw.art/docs/configuration/declarative-deployments/)

