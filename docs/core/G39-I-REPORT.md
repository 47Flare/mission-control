# G39-I — Independência configurável dos módulos administrativos

## Resultado e base

- Base G38: `5c46bf4d30d3ce552c3eb08fe153d8189cf8f8cd`.
- Branch de trabalho: `integration/g39-modular-admin`.
- Core API: `1.1.0`; Plugin Manager existente, sem novo Core ou loader.
- A composição legacy aceita uma seleção confiável por `FLAREBO_LEGACY_MODULES` / `LEGACY_DASHBOARD_MODULES`. O valor omitido mantém todos os 12 módulos administrativos ativos para preservar o comportamento atual. Uma string vazia desativa os módulos administrativos, mantendo os serviços Core e o portal de cliente.
- IDs inválidos, repetidos, Core-owned ou sem dependências requeridas são rejeitados antes de imports opcionais, montagem de blueprints ou inicialização de SQLite.
- O contrato detalhado de rotas, endpoints, métodos, permissões, versões, dependências, inicializadores e estados está em [G39-DEPENDENCY-INVENTORY.json](G39-DEPENDENCY-INVENTORY.json).

## Componentes e dependências

As 12 interfaces administrativas passam a ter seleções independentes no Plugin Manager. A antiga blueprint `clients` foi separada em `client_admin` (gestão opcional) e `clients` (portal obrigatório), sem alterar os caminhos HTTP. A identidade, memberships, contexto de conta, autorização, delegações e revogações continuam no serviço fundamental `clients.py`; não podem ser desativadas por esta configuração.

| Componente | Dependências explícitas | Inicialização local |
|---|---|---|
| `legacy-clients` | Core foundation | Sem inicializador próprio |
| `legacy-activity` | Core foundation | Nenhuma |
| `legacy-hosting` | Core foundation | Schema hosting; publica o provider de inventário já utilizado pelos handlers |
| `legacy-servers` | Hosting | Schema servers e seed local preexistente |
| `legacy-databases` | Hosting, servers | Schema databases |
| `legacy-email` | Core foundation | Inicializador Email; adapta o serviço Maily legacy só quando selecionado |
| `legacy-settings` | Email | Inicializador Settings |
| `legacy-php` | Hosting | Schema PHP |
| `legacy-resources` | Hosting | Schema de limites de recursos |
| `legacy-domains` | Hosting | Schema de definições de domínio |
| `legacy-files` | Hosting | Nenhuma |
| `legacy-support` | Core foundation | Schema Support |

`legacy-client-portal`, `legacy-core-foundation` e `legacy-dashboard-state` são componentes obrigatórios do host, não opções administrativas. `legacy-account-backfills` só é descoberto como ativo quando os módulos com schemas necessários estão selecionados; os dois backfills continuam sem execução fora de `FLAREBO_LAB=1`.

As dependências entre `servers`/`hosting`, `databases`/`servers`/`hosting`, `settings`/`email` e os módulos baseados no inventário de `hosting` são dependências reais dos handlers ou dos schemas atuais. A configuração exige que o responsável as declare; não ativa silenciosamente módulos adicionais. O grafo declarado é completo e acíclico.

## Registo, ciclo de vida e segurança

- A descoberta continua estática e confiável. Todas as fontes são descritas, mas apenas os IDs selecionados e os componentes Core obrigatórios são ativados. Um módulo desativado não invoca o loader/import do seu blueprint; a UI esconde links sem rota montada.
- Cada source tem ID, versão, intervalo Core, entry point confiável, políticas explícitas por endpoint/método, dependências, namespace de configuração por plugin, lifecycle e estado observável em `PluginManager.states`.
- O `LEGACY_DASHBOARD_PLUGIN_CONFIG` do host é passado através de `CoreConfig.for_plugin(id)`. Os adapters legacy atuais não consomem valores específicos; a configuração está disponível para migração posterior sem alterar o contrato.
- O Plugin Manager mantém a ordem: valida seleção/dependências; descobre fontes sem imports; prepara e valida rotas/políticas; regista blueprints; inicializa; expõe estados. CSRF e autorização central por endpoint/método continuam no Manager. Os handlers continuam a validar propriedade e permissões no ponto de uso.
- Uma falha de import/registo de um módulo não selecionado não afeta outros módulos. Uma falha de inicialização aborta a construção da app, que não pode ser servida. Flask não permite rollback geral de blueprints, e os schemas `CREATE TABLE IF NOT EXISTS` de inicializadores anteriores não têm rollback automático; não se afirma atomicidade dos efeitos SQLite.
- A separação de `clients.py` conserva os endpoints Flask `clients.*` do portal e os URLs/métodos observáveis. A blueprint administrativa usa o namespace interno `client_admin.*`; não foram encontrados consumidores desse namespace no repositório. Os caminhos HTTP e métodos foram comparados com G38.
- Não foram adicionadas chamadas externas, workers, migrations operacionais ou alterações aos packages especializados Filer, Maily, SQL-Eler e Ticker.

## Independência e limites

| Capacidade | Resultado G39 | Limite |
|---|---|---|
| Ausência/desativação | Demonstrada por seleção vazia e por ausência individual de cada interface | O serviço Core `clients` e o portal necessário ao login continuam obrigatórios |
| Carregamento individual | Demonstrado para os 12 módulos com apenas dependências declaradas | Alguns módulos exigem outros componentes por dependência real de hosting, servers ou Email |
| Falha controlada | Falha de import num módulo deixa um módulo independente funcional | Falha de inicialização do host aborta toda a app; schemas já criados podem persistir |
| Atualização independente | Mudanças por componente podem ser isoladas em ficheiros/commits | Não há hot reload nem pacote/deploy por módulo; todos partilham o processo, repositório e release |
| Dependências de `auth.py` | Continua sem registo direto ou imports de blueprints administrativos; importa `clients` como autoridade Core e chama a composição | OAuth Google, sessões, rotas próprias, hooks, navegação e monitorização continuam no host `auth.py` |
| Paridade de rotas | 225 pares caminho/método idênticos entre G38 e default G39; 192 pares caminho/método/permissão Core idênticos | A comparação é de código local; não demonstra paridade com publicação |

Não se declara o Dashboard completamente independente. `activity`, `clients`, `hosting`, `servers`, `databases`, Email/Maily, Settings, PHP, recursos, domínios, ficheiros e Support mantêm imports e acesso a serviços legacy. Em particular, `clients.py` combina autoridade Core com handlers administrativos; a separação de blueprints é uma primeira fronteira de ativação, não uma separação de distribuição ou processo.

## Métricas G38 → G39

| Métrica | G38 | G39 |
|---|---:|---:|
| Registos diretos de blueprints em `auth.py` | 0 | 0 |
| Blueprints administrativos selecionáveis | 0 (todos fixos ativos) | 12 |
| Blueprints legacy registados no default | 12 | 13 (portal `clients` obrigatório separado de `client_admin`) |
| Fontes de lifecycle/compatibilidade | 2 | 3 (foundation, estado do Dashboard, backfills) |
| Fontes conhecidas no Manager legacy | 14 | 16 |
| Inicializações diretas em `auth.py` | 0 | 0 |
| Imports diretos dos 12 módulos de UI em `auth.py` | 0 | 0 |
| Serviço obrigatório de identidade importado no host | `clients` | `clients` |
| Ciclos no grafo de dependências declarado | Não aplicável à configuração fixa | 0 |

## Validação

Execução em Windows com Python 3.12.14, `.venv` local e 17 wheels autorizadas da wheelhouse G9.3; `pip check` passou. Os testes foram executados pelo `dev/test.ps1`, sob isolamento de rede, subprocessos e SQLite externa do runner.

- Suite consolidada: resultado final registado no manifesto G39; 17 testes ignorados permanecem separados, não aprovados (10 Filer Linux e 7 Email legados).
- Testes novos: seleção isolada dos 12 módulos com dependências; ausência individual; Core e portal preservados; rejeição de IDs inválidos/dependências omitidas; falha confinada a módulo; grafo acíclico; rota client portal, métodos e CSRF.
- Comparação dinâmica G38/G39 default: 225 pares de caminho/método iguais; 192 permissões Core por caminho/método iguais.
- `git diff --check`: verificado no fecho.
- Não foram usados dados reais nem contactados CTs, Stalwart, MariaDB, OAuth Google ou serviços externos.

## Pareceres

- **Estrutura/Plugin Manager:** GO condicionado — seleção configurável, sources individuais e lifecycle do Manager.
- **Segurança:** GO nos cenários sintéticos cobertos; a autoridade `clients.py`, guardas Core/CSRF e verificações dos handlers foram mantidos. Sem auditoria operacional.
- **Preservação funcional:** GO para URLs/métodos e políticas G38 no default local, cobertos pela suite; namespaces internos dos endpoints admin mudam para `client_admin.*`.
- **Independência:** parcial — ausência/desativação e carregamento seletivo demonstrados; atualizações e releases continuam acopladas ao mesmo código/processo.
- **Bootstrap modular:** parcial — `auth.py` consome seleção do host, mas OAuth Google, sessão, rotas próprias e outras responsabilidades permanecem.
- **Publicação operacional:** não avaliada nem autorizada.
