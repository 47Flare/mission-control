# Mission Control — desenvolvimento e onboarding

**Estado verificado em 2026-12-09.** Esta página é o ponto de entrada para novos agentes. O estado operacional pode avançar sem uma alteração deste ficheiro; confirma sempre o DEV com o comando oficial indicado abaixo antes de usar uma capability ou publicar.

## Repositório e referências

- Repositório oficial: [`47Flare/mission-control`](https://github.com/47Flare/mission-control), remoto `origin`.
- Branch default do GitHub: `main`, commit verificado `3715146ec11f2e2fe65e11f116f35d3d48da4af8`.
- **Base recomendada para novos plugins:** `origin/integration/patricia-core-dev-release` em `e709a518679ce59ce8435266862d13b469a15a15`. Esta é a fonte correspondente à release Atlas DEV efetivamente ativa nesta verificação.
- Release Core DEV observada pelo `dev/plugin-dev.ps1 status`: `atlas-patricia-associations-e709a51`, código `e709a518679ce59ce8435266862d13b469a15a15`; Core e worker ativos, health público HTTP 200.
- O branch `feature/atlas-resource-registry` em `b4f8953859c07d23e61e5b9ad8b62e03b478a03` é histórico: está 270 commits atrás da base DEV. O commit `798cde5…` continua antepassado e é uma referência histórica da publicação do Registry, não a base atual.
- `codex/mcp-expansion-host-lifecycle-integration` em `236dbc3aae660c328d05e157192acc3364f01b18` está 121 commits à frente da release DEV e não está instalado como base DEV; não o uses para desenvolvimento genérico de plugins.
- `main` está 603 commits atrás da fonte DEV observada. Não alinhes refs alterando DEV e não faças merge para `main` ou `develop` sem autorização explícita.

Para verificar uma futura mudança de estado, numa worktree Core atualizada:

```powershell
.\dev\plugin-dev.ps1 status
git fetch --no-tags origin
git rev-parse origin/integration/patricia-core-dev-release
```

O resultado `status` é a fonte operacional para release/serviços/composição; o hash Git identifica a fonte. Uma wheel local, uma branch publicada ou um nome de release por si só não provam que o plugin está instalado.

## Composição DEV verificada

No estado recolhido pelo helper oficial, os nove plugins tinham `Desired=Applied=true` e estas versões:

| Plugin | Versão |
|---|---:|
| Accounting Manager | 0.1.10 |
| Backup Manager | 1.3.3 |
| Core2 Reference | 1.0.0 |
| Domain Watcher | 0.2.8 |
| Maily | 1.8.1 |
| Servers Manager | 1.5.16 |
| SFTP Manager | 0.3.5 |
| SQL Manager | 0.7.27 |
| Ticker | 1.4.5 |

O prefixo de composição observado foi `774d96a0c3db`. Volta a executar `status` antes de depender desta lista; a tabela é um snapshot, não um pin de instalação.

## Contratos e capacidades

| Área | Referência atual | Limite operacional |
|---|---|---|
| Contrato base | Plugin Contract v1.0; Core API 1.1.0 | Declarar uma janela de API que inclua `1.1.0`; manter compatibilidade explícita. |
| Package e rotas | [`PLUGIN_SDK_V1.md`](core/PLUGIN_SDK_V1.md), [`PLUGIN_AGENT_START_HERE.md`](core/PLUGIN_AGENT_START_HERE.md) | Pacote independente, manifesto e exatamente um entry point `47flare.core.plugins`; rotas passam pelo Core, políticas de endpoint e CSRF central. |
| Identidade e autorização | Core `ClientContext`, permissões do manifesto e políticas Core | Revalidar identidade, associação, conta e propriedade por operação. Uma role de navegação apenas filtra UI; não substitui autorização backend. |
| Resource Registry v1 | [`PLUGIN_RESOURCE_DISCOVERY.md`](core/PLUGIN_RESOURCE_DISCOVERY.md) | `context.resources` é in-process; scopes de leitura e portas são host-owned. A descoberta não concede autorização para operar o recurso. |
| Storage e migrações | [`PLUGIN_HOST_CAPABILITIES_V1.md`](core/PLUGIN_HOST_CAPABILITIES_V1.md) | `core.plugin_storage` oferece storage isolado por plugin quando `PluginSource.port_keys` o permite. O plugin gere migrações da sua store; não lê SQLite Core nem dados de outro plugin. |
| Tarefas periódicas | [`PLUGIN_HOST_INFRASTRUCTURE_V1.md`](core/PLUGIN_HOST_INFRASTRUCTURE_V1.md) | Manifesto declara as tarefas; factory regista exatamente as declaradas com `context.register_periodic_task`. O worker separado executa callbacks aprovados. Não escrever diretamente no scheduler nem presumir que um task específico está allowlisted/ativo. |
| Settings e segredos | [`PLUGIN_CONFIGURATION_V1.md`](core/PLUGIN_CONFIGURATION_V1.md) | Usar configuração tipada `context.settings` e `get_secret`; chaves/campos são definidos e aprovados pelo host. Nunca guardar segredos em manifesto, logs ou Git. |
| Auditoria | [`PLUGIN_AUDIT_LOG_CONTRACT_V1.md`](core/PLUGIN_AUDIT_LOG_CONTRACT_V1.md) | Usar o sink Core `context.services.audit`, reason-codes e metadata allowlisted. Não registar texto livre, tokens, IDs crus ou payloads. |
| Notificações | [`NOTIFICATION_DISPATCHER_V1.md`](core/NOTIFICATION_DISPATCHER_V1.md) | `events` sozinho não envia notificação. `notification_events` exige aprovação host-owned; email está desligado por omissão. |
| Application Gateway | [`APPLICATION_GATEWAY_AUTHORIZATION_V1.md`](core/APPLICATION_GATEWAY_AUTHORIZATION_V1.md) | Não é necessário para a UI/API nativa do plugin; essas rotas usam Core. Gateway Host é para aplicações externas com target/upstream e política host-owned. O upstream DEV validado é sintético; não assumir um proxy genérico de plugins. |
| Assistant actions | [`PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md`](core/PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md) | Superfície experimental; não presumir executor estável ou disponível. |

O Core inclui implementações para storage, `core.account_context`, `core.account_directory`, `core.service_entitlements`, configurações, auditoria, Registry e tarefas periódicas. **Isto não concede acesso automaticamente:** o catálogo privado do host decide quais `port_keys`, ações e configurações são injetadas em cada distribuição. Se uma porta não estiver presente, falhar fechado e pedir aprovação pelo processo host-owned; não usar caminhos privados nem introspeção da base Core.

Não há sandbox de processo para plugins: são código confiável carregado no mesmo processo Python do Core. Continuam fora do contrato estável: instalação self-service pelo browser, hot-unload, serviço genérico de renderização de `email_templates`, push e execução de produção para `assistant_actions`.

## Criar uma worktree independente

Atualiza refs sem alterar worktrees existentes; cria uma branch nova a partir da fonte DEV:

```powershell
Set-Location C:\Users\Montas\Documents\47Flare\panel
git fetch --no-tags origin
git worktree add -b codex\<tarefa> ..\worktrees\<tarefa> origin/integration/patricia-core-dev-release
Set-Location ..\worktrees\<tarefa>
git status --short --branch
git rev-parse HEAD
```

Usa nome `feature/<plugin>-<trabalho>` quando o owner do plugin pedir esse padrão; não reutilizes branches/worktrees atribuídas a outra pessoa. Antes de escrever, lê `AGENTS.md`, esta página, `PLUGIN_AGENT_START_HERE.md`, Contract, SDK e documentos da capability utilizada. Regista no plano o SHA-base, Contract/API, portas necessárias, dados sintéticos e testes.

## Desenvolvimento, testes e entrega

1. Implementa só o plugin na sua branch; não alteres Core, outros plugins ou catálogo host para desbloquear uma integração.
2. Usa fixtures sintéticas. Testa autorização permitida/negada, CSRF, escopo de conta, ownership, lifecycle, falha segura e migrations quando aplicável. Não acedas diretamente a SQLite Core ou de peer plugin.
3. Cria wheel numa venv/build isolada, valida manifesto/entry point, `pip check`, testes do plugin e o harness SDK aplicável. Regista branch, commit, wheel SHA-256, versão dos contratos, testes e limitações.
4. Publicar a branch GitHub e instalar/ativar no DEV são etapas diferentes. Usa `dev/plugin-dev.ps1 publish` apenas para push normal de branch limpa; usa `verify`/`deploy` só com autorização expressa e artefactos aprovados. Não contornes predecessor, catálogo, lock nem healthcheck.
5. Não faças merge em `main`/`develop` nem deploy sem autorização aplicável. Atualiza este documento quando mudarem base DEV, contratos, plugins instalados ou comandos oficiais.

### GitHub no sandbox Codex

Nesta máquina, `git ls-remote` e `git fetch` falharam no sandbox normal com GCM `NtCreateDirectoryObject (0xC0000022)`, mas tiveram sucesso com o mecanismo normal de aprovação de execução elevada. O helper Git configurado é `manager`; não o alteres nem copies tokens. A identidade `gh` apresentou um token inválido em `gh auth status`, que é distinto do caminho GCM usado por Git. Para operações Git, pede a aprovação suportada da execução normal do comando oficial quando o sandbox bloquear. Se for necessária a CLI `gh`, o proprietário deve reautenticar pela via oficial `gh auth login --web`; não tentar recuperar/editar tokens manualmente.

## Estado do inventário local/remoto

Snapshot read-only de 2026-12-09, depois de `git fetch --no-tags origin` no clone central e antes de criar a worktree desta documentação: GitHub API enumerou 255 branches remotas; clone tinha 447 refs de branch locais, das quais 199 sem branch remota com o mesmo nome; 7 branches remotas não tinham ref local com o mesmo nome. Havia 445 worktrees registadas, 50 dirty e zero paths em falta. Esta worktree de documentação foi criada depois da contagem; as suas alterações estão isoladas numa branch nova.

Relação das 255 refs remotas com a base DEV: 83 são ancestrais/contidas na base, 10 têm a base DEV como ancestral, 162 divergiram. Estes números descrevem topologia Git, não atividade nem estado de abandono. A auditoria não encontrou prova suficiente para eliminar ou declarar branches/worktrees abandonadas; ownership/uso tem de ser confirmado pelo responsável. Preserva alterações locais e usa commits/PRs/ancestralidade para classificar integração, não a idade do nome da branch.

## Responsabilidades e coordenação

- **Atlas / Core owner:** Core API, contratos genéricos, identidade, autorização e decisões de compatibilidade.
- **DevOps:** helpers host-owned, catálogo privado, composição/worker, publicação e estado operacional do DEV.
- **Owner de plugin:** código, manifesto, versão, testes, wheel e documentação do próprio plugin.
- **Security Watcher:** análise e correções de segurança na sua branch; validar contra a base DEV indicada e solicitar apenas as portas host-owned necessárias.
- **Integration owner:** compor branches após revisão e CI, preservando autoria/commits; não altera trabalho de outras worktrees sem coordenação.
- **Reviewer independente:** revisão e evidência, sem publicação/ativação salvo autorização separada.

Coordena pela conversa/tarefa do owner correspondente. Uma mensagem de handoff não substitui a inspeção do SHA/CI nem a autorização operacional.

## Manutenção desta referência

Atualizar quando mudar release/source DEV, lista de plugins/versões, Core API/contrato, estado de capabilities, auth Git suportada ou procedimentos oficiais. Sempre registar data, SHA do source consultado, fonte do status e o que é código versus composição operacional. Não atualizar snapshots com base em branches locais não publicadas ou relatórios sem prova independente.
