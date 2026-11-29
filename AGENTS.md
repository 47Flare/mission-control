# 47Flare Mission Control — instruções para agentes

## Fonte de verdade

Antes de qualquer trabalho, lê [`docs/ECOSYSTEM_GUIDE.md`](docs/ECOSYSTEM_GUIDE.md). Este guia identifica a linha modular atual, separa código de runtime e histórico, indica a confiança de cada estado e encaminha para contratos técnicos. Se um documento histórico contradisser o estado atual, prevalece o guia central e o registo de release mais recente confirmado.

Confirma sempre `git status`, branch, HEAD e worktrees antes de editar. O GitHub privado `47Flare/mission-control` é a referência central; `main`, `develop`, branches antigas e worktrees não são automaticamente a base atual do DEV. Não mistures o painel legado (`panel/`) com o Core modular (`core/`, SDK e plugins).

## Segurança e âmbito

- Mantém identidade, sessão, contexto de conta, autorização, CSRF e auditoria sob autoridade do Core. Revalida permissão, associação, entitlement, grant e propriedade do recurso no backend em cada operação.
- Não exponhas credenciais, cookies, tokens, chaves, payloads de recuperação ou dados privados em Git, logs ou relatórios. Não acedas à SQLite operacional do Core ou de outro plugin por fora dos contratos publicados.
- Preserva isolamento entre contas, revogação, expiração e falha fechada. A seleção de conta/recurso, uma feature, package ou associação de serviço não concede acesso por si só.
- Operações no DEV só são autorizadas quando o pedido aplicável as autoriza expressamente. Identifica o CT/serviço e usa o procedimento oficial atual. Uma autorização de uma missão não se estende a clientes reais, serviços partilhados ou outros CTs.
- Não contornes recusas do executor, preflight, autenticação, integridade ou revisão automática. Não faças force-push nem merges para `main`/`develop` sem autorização explícita.
- Antes de alterar ou publicar, verifica trabalho concorrente, cria backup conforme o procedimento e confirma rollback. Não restaures uma base operacional antiga sobre escritas posteriores.

## Trabalho Git e colaboração

- Usa uma branch e worktree dedicadas por tarefa. Baseia o trabalho na referência atual confirmada, não num branch fixo assumido. Coloca worktrees em `C:\Users\Montas\Documents\47flare\worktrees` quando disponível.
- Não edites a worktree de outro agente. Antes de retomar uma tarefa, confirma a respetiva atribuição, branch, estado sujo e comunicação de handoff. Para descobrir worktrees, usa `git worktree list --porcelain`; este inventário é dinâmico e não deve ser copiado para documentação permanente.
- Publica apenas a branch da tarefa quando autorizado e através dos mecanismos aprovados. Confirma commit remoto e release/runtime separadamente: push não é deployment.

## Desenvolvimento de plugins

Antes de criar/adaptar um plugin, começa por [`docs/core/PLUGIN_AGENT_START_HERE.md`](docs/core/PLUGIN_AGENT_START_HERE.md) e consulta o [índice de contratos](docs/core/PLUGIN_DOCUMENTATION_INDEX.md), [Plugin Contract v1](docs/core/PLUGIN_CONTRACT_V1.md), [SDK v1](docs/core/PLUGIN_SDK_V1.md), [permissões e isolamento](docs/core/PLUGIN_PERMISSIONS_ISOLATION_V1.md) e [pacotes e serviços](docs/core/PLUGIN_PACKAGES_SERVICES_V1.md).

- Regista as versões Plugin Contract, Core API e extensões utilizadas; verifica-as contra o Core DEV atual.
- Distribui como package independente, com manifesto e entry point aprovado. Não alteres Core, rotas/templates do Core ou outros plugins para integrar uma funcionalidade de plugin, salvo missão Core explicitamente atribuída.
- Usa apenas `context.resources` e portas declaradas, aprovadas pelo host e disponíveis na composição. O manifesto não aprova a si próprio.
- `features`, `permissions`, `services`, entitlements e grants são conceitos diferentes. O package define um teto contratado; não atribui grants, associa serviços nem provisiona infraestrutura.
- Métodos mutáveis exigem autorização backend e CSRF. Navegação/visibilidade não é controlo de acesso.
- Plugins são carregados no processo do Core: a composição reduz acesso acidental, mas não é sandbox de código hostil. Só instalar distribuição revista e aprovada.
- Testa quando solicitado ou exigido pela tarefa, com dados sintéticos e casos de negação/isolamento. Descreve precisamente o que os testes cobrem e o que não cobrem.

## Legado e pré-visualização

`panel/`, `dev/run_local.py`, `auth.py` e módulos Flask/SQLite antigos descrevem a aplicação legada e a respetiva fixture local; não são a implementação de referência do Mission Control modular publicado. Consulta o guia central antes de usar esses comandos. A pré-visualização local usa dados artificiais e não deve ser exposta à rede nem apresentada como validação do runtime real.

## Atualização documental obrigatória

Cada publicação de módulo/release ou alteração de arquitetura atualiza, no mesmo trabalho, o guia central, o índice técnico pertinente e o registo da release. Indica data, branch/commit, release observada, evidência, limites e rollback; nunca transforma uma observação antiga em estado atual. Não registes segredos ou dados pessoais.
