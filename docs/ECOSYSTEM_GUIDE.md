# 47Flare Mission Control — guia central do ecossistema

**Atualizado em:** 29-11-2026  
**Repositório:** privado `47Flare/mission-control`  
**Âmbito:** orientação de agentes e estado conhecido do Core modular, Mission Control e plugins.

> **Regra de atualidade:** este documento é um mapa, não substitui a verificação do runtime. O snapshot de serviços/release abaixo foi lido pelo procedimento oficial `dev/core-release.ps1 status` em 29-11-2026 13:12 UTC. Antes de publicar, instalar, alterar dados ou afirmar estado operacional, confirma novamente a release, composição, serviços e health. Registos em `docs/core/releases/` descrevem o que ocorreu na respetiva data, não o estado presente.

## Começar em 5 minutos

1. Lê este guia e [AGENTS.md](../AGENTS.md).
2. Confirma checkout, branch, HEAD, alterações locais e worktrees: `git status --short --branch`, `git log -5 --oneline`, `git worktree list --porcelain`.
3. Confirma a branch de referência e o commit compatível com o runtime DEV. O remoto privado é a fonte Git; branches especializadas podem estar adiantadas, incompletas ou divergentes.
4. Para Core, começa em `core/` e consulta [Core 2.0](core/CORE2-ARCHITECTURE.md), [fundação](core/CORE2-FOUNDATION.md), [Phase B](core/CORE2-PHASE-B.md) e o registo da release relevante.
5. Para plugins, começa em [PLUGIN_AGENT_START_HERE.md](core/PLUGIN_AGENT_START_HERE.md) e no [índice de contratos](core/PLUGIN_DOCUMENTATION_INDEX.md).
6. Para operação de wheels, lê [Desenvolvimento e publicação de plugins](AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md). Para Core, usa o promotor documentado em `docs/core/MC_DEVOPS_CORE_01.md` e o helper correspondente em `dev/`; não substituas um procedimento por comandos improvisados.
7. Mantém alterações na branch/worktree atribuída e documenta a evidência/limitações no mesmo commit.

## Repositórios, branches e worktrees

### Referência oficial

- Repositório privado: [`47Flare/mission-control`](https://github.com/47Flare/mission-control).
- A branch `main` é a default do repositório, mas **não é automaticamente** a linha do Core DEV.
- `develop` e branches antigas `feature/*` preservam linhas de trabalho e história; não assumas que representam o runtime.
- Uma referência local observada nesta atualização foi o commit `9207ad70d0aa05f65c764e1634e7e630aec950b5` na branch `feature/mc-devops-executor-update-02`, relativo ao executor de publicação. Não é declaração de branch canónica nem da release ativa do Core.
- O branch `feature/atlas-resource-registry` contém a evolução do contrato Resource Registry; o commit remoto observado durante a revisão foi `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`. Trata-se de referência de contrato/histórico: confirma a compatibilidade da branch e o HEAD remoto antes de a usar como base.

O ambiente Windows mantém muitas worktrees, incluindo branches `agent/*`, `feature/*`, `atlas/*`, `integration/*` e árvores de missões históricas. O inventário muda continuamente e pode incluir árvores sujas, destacadas ou abandonadas. **Não copiar um inventário de `git worktree list` para uma lista permanente.** Antes de editar, relaciona caminho, branch, HEAD, estado e tarefa atribuída. A documentação em [docs/agents](agents/README.md) descreve especializações; a posse de uma branch é sempre específica à missão e ao handoff.

### Especializações usuais (não são atribuições permanentes)

| Área | Responsabilidade típica |
|---|---|
| Atlas/Core | Identidade e sessão, arquitetura host-owned, composição, Plugin Manager, Gateway, contas/packages, contratos e publicação Core. |
| Seth/Mission Control UX | Dashboard Shell, navegação, acessibilidade, responsividade e apresentação. |
| Maily | Gestão de email/caixas e integração autorizada com serviços de correio. |
| SQL Manager / SQL-Eler | Gestão SQL/phpMyAdmin e integrações SQL dentro do âmbito declarado no respetivo agente. |
| Servers Manager | Inventário de servidores, sites/alojamentos e métricas associadas. |
| SFTP Manager | Acessos SFTP por recurso/binding e integração com o agente SFTP autorizado. |
| Domain Watcher | Monitorização de domínios/DNS. |
| Ticker | Suporte/tickets. |
| Backup Manager | Arquivos, cópias e operações de backup autorizadas. |
| MCP Server | Exposição de ferramentas/contratos MCP; trabalho separado e ainda em evolução, validar branch e handoff. |

Confirma sempre o agente atualmente atribuído e o seu estado através da conversa/worktree, sem presumir que a especialização acima confere autorização sobre runtime, outros plugins ou contas.

## Arquitetura do produto

O Mission Control publicado evoluiu para um Core modular (“Core 2.0”) com Dashboard Shell e plugins. O checkout ainda contém uma aplicação Flask antiga em `panel/`, `auth.py` e `dev/run_local.py`; essa linha é legado/fixture e **não é equivalente** ao Core modular. O README e alguns documentos mais antigos descrevem esse legado; os contratos `docs/core/*` descrevem arquitetura e evolução modular, enquanto os release notes descrevem resultados datados.

### Fronteiras

- **Core:** autenticação/identidade, sessão, contexto de conta, autorização backend, CSRF, auditoria, catálogo de packages/services, composição e navegação global.
- **Plugin:** lógica de domínio e estado operacional próprio, através do contrato e portas aprovados; não cria identidade/sessão/permission engine paralelo.
- **Plugin Manager/composition root:** valida distribuição/manifesta, dependências e compatibilidade; aprova fontes/capabilities e compõe aplicações. Instalar uma wheel não equivale a aprovar nem ativar o plugin.
- **Dashboard Shell:** mantém identidade visual e navegação global; as entradas do plugin surgem conforme estado e autorização, mas esconder um link nunca substitui autorização na rota.
- **Resource Registry:** índice de recursos/relacionamentos com ownership por conta, provider e época. Não é inventário operacional, store de credenciais ou concessão de permissão.
- **Application Gateway:** encaminha aplicações externas autorizadas; target/upstream e política são host-owned. Recibos/handoffs têm escopo, expiração e uso controlado; aplicações reais requerem validação de ponta a ponta.
- **Worker:** executa tarefas de ciclo de vida/background configuradas e acompanha composição; verificar heartbeat e logs, além do estado do serviço.

Plugins executam no processo Python do Core: portas e composição evitam acesso acidental e limitam APIs, mas não são uma sandbox contra Python malicioso. Distribuições ativadas têm de ser confiáveis e revistas.

### Contratos atuais de referência

- Plugin Contract **v1.0** e Core API **1.1.0** constituem a base contratual dos documentos de plugin.
- Resource Registry **v1** está implementado/publicado em snapshots documentados; valida release ativa antes de depender de extensão opcional.
- Application Gateway tem contratos v1.0/v1.1/v1.2, incluindo autorização administrativa por recurso em releases/candidatas identificadas. A presença de contrato no código não demonstra que uma política host-owned/target esteja ativa.
- Capability keys são aprovadas pelo host/catalog e vinculadas à distribuição. Manifestos não autoaprovam portas.
- Usa o documento técnico específico e a release atual; não trate o número de versão da API como prova de que todas as extensões opcionais estão disponíveis.

## DEV e serviços

### Topologia conhecida (confirmar antes de operar)

| Identificador | Função conhecida | Limite |
|---|---|---|
| CT 47000 | Core modular, Plugin Manager, worker, APIs host-owned e Gateway Host conforme composição/release. | Não editar SQLite operacional nem fazer `pip install` direto no runtime. Usar helpers oficiais autorizados. |
| CT 47001 | Edge/Caddy/proxy e componentes de infraestrutura, incluindo integração SFTP conforme configuração operacional. | Serviços partilhados; alterações exigem âmbito explícito e validação do vhost/unidade afetada. |
| CT 47003 | Laboratório SQL/phpMyAdmin referido em missões anteriores. | Confirmar se continua ativo e qual a wheel/runtime antes de qualquer teste. |
| CT 247 | Serviço MariaDB real protegido, excluído do âmbito destas jornadas sintéticas. | Não contactar/alterar salvo autorização explícita própria. |

- URL canónico do Mission Control: `https://mc.47flare.com`; callback Google implementada: `/auth/google/callback`. Confirma DNS, callback autorizada e release antes de diagnosticar uma indisponibilidade.
- `https://47flare.com/dashboard/` é uma URL histórica/legada usada em documentação anterior; não a usar como prova de runtime modular nem de equivalência com `mc.47flare.com`.
- `core.47flare.com` foi usado por fluxos de integração/Gateway. Confirma no código/configuração de edge o papel atual antes de o usar.
- **Release Core confirmada:** `atlas-mc-permissions-ux-03-f51cda9`, em `/opt/47flare-core-standalone/releases/atlas-mc-permissions-ux-03-f51cda9`.
- **Serviços confirmados ativos:** Core, worker, Gateway Host e Gateway proxy.
- **Health confirmado:** `PUBLIC_HEALTH 200`, `GATEWAY_HEALTH 200`.
- **Composição confirmada:** ID prefix `e2723d7c86ae`; os oito plugins abaixo tinham `Desired=true`, `Applied=true` e a mesma composição.

Não escrever em serviços compartilhados, recursos de clientes ou sistemas externos para “confirmar” documentação. Testes devem usar contas/recursos sintéticos e o método oficial de cada componente.

## Autenticação e identidade

- O Core é autoridade para sessão, identidade ativa, papel e decisão de acesso. Superadmin não recebe permissões de plugin nem acesso a recurso só por existir o papel.
- Google OAuth usa state/sessão e validações do provedor (assinatura, issuer, audience, expiração e email verificado, conforme o contrato implementado). Primeira associação permitida usa email Google verificado para uma identidade Core existente/ativa; subject persistido é usado nos logins seguintes. Subject já vinculado a outra identidade, email duplicado/ambíguo, email não verificado, utilizador inativo ou desconhecido deve falhar fechado. Confirma comportamento na release de autenticação ativa antes de assumir detalhes de um fluxo de convite.
- A callback canónica documentada é `https://mc.47flare.com/auth/google/callback`; os endpoints Google só ficam operacionais se credenciais protegidas válidas estiverem configuradas no runtime.
- Convites, reset de password e associação de identidades não podem elevar permissões. Não usar coincidência de email isolada para conceder acesso administrativo.
- Logout invalida a sessão conforme o mecanismo Core; rotas protegidas têm de validar sessão no servidor, não só a apresentação do Dashboard.
- Nunca pedir ou registar passwords, códigos, access/refresh tokens, cookies, state ou segredos OAuth.

## Accounts, packages, serviços e autorização efetiva

Os objetos abaixo têm efeitos diferentes:

| Objeto | O que representa | O que não faz sozinho |
|---|---|---|
| Account | Limite de isolamento/contrato do cliente. | Não comprova identidade nem acesso a qualquer recurso. |
| Package version | Oferta imutável, features/capabilities e limites configurados. A atribuição fica ligada a uma versão. | Não cria grants individuais, associação de serviço, recurso nem provisionamento remoto. |
| Feature | Capacidade funcional da oferta/seleção de pacote. | Não é autorização de endpoint. |
| Permission/capability | Ação que o plugin declara e backend verifica, por exemplo `sql-manager:view`. | Estar no manifesto não atribui grant. |
| Service association/entitlement | Serviço/limites contratados associados à conta. | Não provisiona destino nem concede operation grant. |
| Individual grant | Direito explícito de utilizador dentro da conta. | Não ultrapassa estado inativo, entitlement ausente, `deny`, falta de serviço/recurso ou plugin indisponível. |
| Resource Registry record | Referência canónica a recurso, provider, conta, estado, relações/época. | Não guarda credenciais e não autoriza operação por si só. |

Autorização efetiva valida identidade ativa, conta/contexto derivado no servidor, membership, plugin ativo e compatível, permission/grant, entitlement quando aplicável, associação ativa, ausência de `deny`, propriedade e estado do recurso, e CSRF para métodos mutáveis. Aplicações administrativas por recurso exigem decisão host-owned limitada à conta/recurso/operação e revalidação em cada request. Ver [Packages/Services](core/PLUGIN_PACKAGES_SERVICES_V1.md), [Permissions/Isolation](core/PLUGIN_PERMISSIONS_ISOLATION_V1.md), [Admin Resource Authorization](core/ADMIN_RESOURCE_AUTHORIZATION_V1.md) e [Resource Registry](core/PLUGIN_RESOURCE_DISCOVERY.md).

### Ofertas sintéticas reportadas

O operador reportou criação no DEV dos packages ativos **“47Flare Managed — Plano A v2”** e **“47Flare Managed Private — Plano C v2”**. Foram preparados para atribuição manual e não criam contas. No momento da decisão, capabilities/services e limites eram configuração de oferta, não grants automáticos nem provisioning. Confirmar existência/versão/estado no Package Manager antes de atribuir; este guia não é fonte de estado transacional.

- Plano A: 50 GB contratado/informativo; Customer Storage está em `monitoring_only`, sem enforcement automático. Estimativas SQL são estimativas lógicas, não ocupação física confirmada; backups foram excluídos da quota contratada nesta fase.
- Plano C: quota personalizada por conta através da configuração Customer Storage existente, também informativa/monitoring-only segundo o estado comunicado. Infraestrutura/serviços associados devem ser aprovados e ligados explicitamente à conta.
- Packages não concedem Superadmin nem permissões administrativas globais. Associação de package não é concessão de grants aos utilizadores.
- Dívida técnica documentada: quota global herdada, agregação categorial, contabilização SQL/backups, automatização de grants e associações, quotas personalizadas, enforcement configurável e rollout progressivo de plugins.

## Plugins — inventário conhecido

Snapshot consultado pelo `plugin-dev.ps1 status` em **29-11-2026 13:12 UTC**:

| Plugin | Versão reportada | Domínio / limite de interpretação |
|---|---:|---|
| Backup Manager | 1.3.3 | Gestão de arquivos/cópias; política e quota de backups são separadas da quota contratada até decisão explícita. |
| Core2 Reference | 1.0.0 | Plugin de referência/desenvolvimento; consta ativo na composição. Política Core anterior ocultou-o da navegação normal; confirmar esse comportamento separadamente. |
| Domain Watcher | 0.2.6 | Monitorização de domínio/DNS; não implica edição de DNS. |
| Maily | 1.8.1 | Gestão de mailbox/correio; operações dependem de serviços, integração e grants explícitos. |
| Servers Manager | 1.5.15 | Recursos de servidores/alojamentos; uma medição só vale se completa, aceite pelo ledger/Core e com provenance. |
| SFTP Manager | 0.3.5 | Gestão de acessos através de binding/agent autorizado; não inferir alvo por nome/perfil. |
| SQL Manager | 0.7.24 | Bases/utilizadores/quota e fluxo phpMyAdmin Signon/Gateway; privilégios SQL limitados ao declarado/autorizado. |
| Ticker | 1.4.5 | Tickets/suporte; notificação/email dependem das interfaces e políticas atualmente habilitadas. |

Estado verificado para os oito no snapshot acima: `Desired=Applied=Active`, todos com o mesmo prefixo de composição.

## Customer Storage e métricas

- Resource Registry mantém IDs, owner account, provider/epoch, relações e estado canónico; reconciliação/epoch não deve ser ignorada para “fazer aparecer” recursos.
- Ledger Core deve preservar histórico append-only e distinguir `measured`, `estimated`, `partial`, `unavailable` e desconhecido. Desconhecido não é zero; parcial/unavailable não substitui última medição completa.
- Plano/quota `monitoring_only` é informativo. Não prometer suspensão automática ou bloqueio de consumo.
- Servers Manager: leitura física real só pode ser declarada após medição completa do agente Filer e aceite Core. Ver falhas/motivos nos relatórios MC-HOSTING-STORAGE; mocks não contam como medição.
- SQL Manager: consumo apresentado como estimativa lógica não é leitura física de filesystem.
- Backups: reporting separado; no desenho comunicado, ficam fora da quota comercial contratada.
- Maily: a métrica de mailbox tem de ser discriminada por fonte, estado e timestamp.
- Evita dupla contagem entre hosting/sites e armazenamento de backup. Para dúvidas sobre fórmula e UI, consulta docs de Customer Storage e última missão auditada.

## Gateway, segurança e auditoria

- CSP, CSRF, mTLS, validação de origem, autenticação OAuth, autorização por recurso, handoff de uso único, expiração/revogação e isolamento A/B são invariantes. Não os relaxar para resolver falhas.
- Gateway deve validar método, path/target, serviço, recurso, conta/sessão e autorização host-owned a cada pedido; broker troca recibos via mTLS. Não colocar recibos em browser logs/HTML/URL.
- Proxy/Caddy, Gateway Host e Core são componentes distintos. Health do edge HTTP não substitui verificação da unidade e da API do Gateway Host.
- Central Logs/Auditoria reúne eventos de domínio/Core, mas cada release e fonte pode ter cobertura distinta. Reason-code sanitizado e IDs de correlação são preferíveis a payloads; nunca incluir tokens, cookies, passwords ou dados de query.
- Auditoria inclui resultados allow/deny/revoke e ações administrativas relevantes. Falha de audit sink deve manter o comportamento fail-closed quando o contrato assim determina.
- Superadmin em operação sobre conta cliente não é impersonation: precisa contexto explicitamente resolvido e autorização temporária, específica ao recurso/operação, sujeita a expiração, revogação e auditoria.

## Procedimentos de desenvolvimento e publicação

1. Confirmar fonte Git e contrato compatível com runtime; proteger trabalho paralelo com worktree própria.
2. Alterar apenas componente sob responsabilidade e manter diff pequeno.
3. Executar testes pedidos/relevantes com dados sintéticos; testes isolados não provam funcionamento no runtime.
4. Rever segredos, diff, proveniência da wheel/commit e compatibilidade.
5. Para plugin: usar [MC-DEVOPS-01](AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md) / `dev/plugin-dev.ps1` e cumprir SHA aprovado, catálogo host-owned, lock, preflight, backup, deploy sequencial e rollback.
6. Para Core: usar [MC-DEVOPS-CORE-01](core/MC_DEVOPS_CORE_01.md) / helper oficial existente; não usar deploy de wheel para atualizar Core. Confirmar predecessor, concorrência, backup, health real e plano de rollback antes de promoção.
7. Depois do deploy, verificar release real, Core, worker, Gateway Host, proxy e Current/Desired/Applied/Active. Confirmar o comportamento funcional que motivou o deploy; HTTP 200 sozinho não prova jornada.
8. Registar data, branch/commit, artefacto/hash se aplicável, release, backup, testes e pendências no mesmo PR/commit documental.

Push GitHub, wheel construída, teste local, helper “preparado” e código instalado fisicamente são estados diferentes. Reportar cada um com precisão.

## Estado por maturidade

| Camada | Classificação | Nota |
|---|---|---|
| Core 2 / Dashboard Shell | Operacional no DEV segundo releases documentadas | Verificar release/health antes de usar; não confundir com preview legado. |
| Core identity/Google OAuth | Implementado e release operacional reportada | Revalidar callback/domínio e sessão por release; não concluir sucesso só pela página de login. |
| Plugin Contract v1 / SDK | Publicado como interface de integração | Extensões host-owned exigem allowlist/composição/runtime correspondente. |
| Resource Registry v1 | Implementado e publicado em releases identificadas | Discovery não equivale a autorização ou armazenamento operacional. |
| Application Gateway | Contratos e integração em releases | Cada target real depende de política/upstream e validação; verificar versão e serviço. |
| Plugins listados | Instalados/ativos no último estado comunicado | Versões/estado precisam de consulta ao Plugin Manager no momento da tarefa. |
| Customer Storage enforcement | Planeado/dívida técnica | Atualmente `monitoring_only` no estado comunicado; sem suspensão automática. |
| Assistant actions/Kiki | Experimental | Sem executor geral disponível; ver [experimental contract](core/PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md). |
| Push mobile | Planeado/futuro | Não confundir com Notification Dispatcher/email. |
| Plugin self-service upload | Não assumir disponível | Catálogo/instalação permanecem host-owned conforme release. |
| Plugin isolation | Por capability/process APIs, não sandbox | Código plugin ativo é confiável e executa no processo Core. |
| Legacy Flask runner | Fixture local/legado | Não é prova de DEV, OAuth real, Gateway ou integração de plugin. |

## Índice técnico

- [Core 2 architecture](core/CORE2-ARCHITECTURE.md)
- [Plugin entry guide](core/PLUGIN_AGENT_START_HERE.md)
- [Plugin Contract](core/PLUGIN_CONTRACT_V1.md), [SDK](core/PLUGIN_SDK_V1.md), [API index](core/PLUGIN_DOCUMENTATION_INDEX.md)
- [Packages/services](core/PLUGIN_PACKAGES_SERVICES_V1.md), [permissions/isolation](core/PLUGIN_PERMISSIONS_ISOLATION_V1.md)
- [Resource Registry](core/PLUGIN_RESOURCE_DISCOVERY.md), [admin resource authorization](core/ADMIN_RESOURCE_AUTHORIZATION_V1.md)
- [Gateway authorization](core/APPLICATION_GATEWAY_AUTHORIZATION_V1.md), [Gateway DEV operations](core/APPLICATION_GATEWAY_DEV_OPERATIONS.md), [SQL Signon](core/APPLICATION_GATEWAY_SQL_SIGNON_V1_1.md)
- [Core release procedure](core/MC_DEVOPS_CORE_01.md), [plugin release procedure](AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md)
- [Agents and handoffs](agents/README.md), [historical mission records](coordination/ACTIVE_MISSIONS.md)

`docs/coordination/ACTIVE_MISSIONS.md` e documentos `Gxx`/release são snapshots históricos: confirmar último handoff/branch e não interpretá-los como lista de tarefas atuais.

## Manutenção deste guia

Atualiza este documento sempre que mudar arquitetura publicada, contratos, versões/estado de plugins, endpoints de auth, topologia DEV ou procedimento de publicação. A entrada deve ligar ao documento normativo, identificar commit/release e indicar se o estado foi testado, observado ou apenas planeado. Atualiza README e AGENTS se o ponto de entrada ou invariantes mudarem. Revê contradições em documentos técnicos e converte snapshots antigos em notas explicitamente datadas, em vez de apagar histórico de release.
