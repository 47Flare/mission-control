# G40-I — Independência real dos módulos

## Resultado executivo

**Base G39:** `51fe8716f1a126f834a7ab76c80a7191233b8a97` (`integration/g39-modular-admin`).

**Branch de trabalho:** `integration/g40-independent-modules`.

**Commits G40:** `70d2f39c16004f9243169e4f5841428116dfd748` (package Activity e fronteira host); `22a1a1250879dabf5a3e26ecf4b624a802a828e0` (atualizações independentes Activity/Ticker); `23354f356f13e78d11afb7f42c56282d973b7aec` (filtro de data propriedade de Activity); `16131adb8d9ed39abccc4b04245264f47c1b77bb` (ensaio reproduzível de update/rollback); `f50c1ee5e4e1a61ca31d648c4c947dd3d3f3ac10` (manifesto SQL-Eler em distribuição instalada); `004471ec5d2060bf9bfad2085d275c6917415924` (SQLite do update lab restrita à pasta temporária).

**Core API:** `1.1.0`; Plugin Manager e contrato v1 existentes, sem segundo Core ou registry.

**Conclusão:** independência contratual e de atualização foram demonstradas para Ticker e Activity. A seleção individual das 12 interfaces legacy continua preservada. A independência de instalação é parcial: os quatro packages especializados e Activity têm fronteiras declarativas, mas não foi possível construir wheels nesta sessão; as outras 11 interfaces continuam implementações root/compatibilidade. A independência operacional e a paridade com a publicação não foram avaliadas nem aprovadas.

## Alterações

### Catálogo de plugins especializados

`core/plugin_sources.py` mantém a lista confiável existente, mas lê versão, intervalo Core e dependências de manifests pertencentes a Filer, Maily, SQL-Eler e Ticker. O Core continua a fixar distribuição, caminhos dos manifests na source tree e distribuição, ID, entrypoint, módulo, capabilities e inicialização. A leitura do JSON não importa o package. O caminho SQL-Eler foi alinhado com a distribuição existente `47flare-database-manager` (`sql_eler/manifest.json`) e verificado por teste de metadata sintética. Manifesto ausente ou inválido torna esse package indisponível sem bloquear a composição de outros plugins. IDs explicitamente ativados continuam sujeitos ao estado `missing` do Plugin Manager.

### Activity como package opcional

`activity.py` e o template root foram movidos para `activity_plugin`, com `pyproject.toml`, manifesto, interface estreita `ActivityReadPort`, lifecycle e template dentro do package. A origem da consulta SQLite fica em `LegacyActivityReadService`, no adapter da composição host, para que o package não conheça `clients.py`, `hosting.py`, `servers.py`, Support, Maily, SQL ou Filer. A seleção do manager declara as dependências dos esquemas de auditoria de hosting e servers.

O teste com package ausente confirma que Core, portal obrigatório, Hosting e Servers continuam a arrancar; Activity fica `missing`. A página mantém o URL `/dashboard/activity`, endpoint `activity.index`, política `admin:view` e navegação autorizada pelo Core. O template continua a usar o shell comum `client_base.html`; não se declara independência do tema/layout do Dashboard.

O ensaio de update revelou que o template inicial dependia do filtro global `local_time` de `auth.py`. Activity passou a registar o seu filtro `activity_local_time` ao registar o blueprint, mantendo a formatação Lisboa sem exigir alteração do Core ou de `auth.py`. O helper update-lab confirma que a versão atual renderiza sem o filtro legado; a versão inicial necessita dele.

### Core clients sem import de handlers opcionais

`clients.client_module_has_resources` já não importa `databases` nem `email_manager`. Consulta a capability host `47flare.client_module_resource_check`, que falha fechado se ausente ou com erro. A composição legacy instala a capability depois de ativar o Plugin Manager; a implementação consultada só é importada quando a UI pede a verificação e o módulo está ativo. Isto reduz o grafo de imports do Core. A capability ainda conhece as duas fachadas legacy, pelo que é uma ponte C transitória, não um novo contrato permanente.

### Navegação e disponibilidade

O Core fornece o helper genérico `core_path_available`, que consulta apenas o mapa de rotas da aplicação e oculta ligações legacy sem endpoint ativo. `auth.py` injeta no template os itens de navegação do Plugin Manager que estejam autorizados para a identidade Superadmin atual. A decisão continua no serviço Core; a presença no menu não substitui as guards dos endpoints.

### Ticker 1.0.1

O estado administrativo passa a incluir `inbound_transport` em `missing_dependencies` quando o adaptador não existe. O estado continuava `degraded`; a mudança torna o diagnóstico consistente e observável. Manifesto e metadados do package indicam 1.0.1. Não altera transporte, workers, Maily ou Support.

## Dependências e classificação A–E

A matriz detalhada, com imports estáticos observados e fronteiras, está em [G40-DEPENDENCY-INVENTORY.json](G40-DEPENDENCY-INVENTORY.json). A leitura das dependências é estática; imports condicionais e comportamento operacional precisam de análise de chamada.

| Área | Estado e classes dominantes |
|---|---|
| Identidade, sessões, autorização, clientes, associações, delegações e revogações | **A** — permanecem Core obrigatório em `clients.py`/Plugin Manager. Não são plugins opcionais. |
| Filer, Maily, SQL-Eler e Ticker | **B** para `PluginContext`/contratos Core; **C** para facades e adapters legacy ainda usados no bootstrap. Ticker não importa Support; usa o adapter contratual. Maily não importa Ticker. O provider MariaDB está dentro do package SQL-Eler. |
| Activity | **B** — `ActivityReadPort` scoped. **C** — serviço host conhece o schema SQLite legacy e o template usa o shell partilhado. |
| Hosting, Servers, Databases, PHP, Resources, Domains, Files e Support legacy | **A/C/D** — dependências explícitas em `clients.py`, `hosting.py`, `servers.py` e facades; estão declaradas no grafo G39, mas ainda não são fronteiras de distribuição. |
| Processos, filesystem e providers reais | **E** — rotas de inventário/monitorização podem usar operações externas quando chamadas. Não foram acionadas. Filer operacional, Maily real, provider SQL e workers Ticker permanecem desligados/guardados. |

Não foi identificado um ciclo de import estático residual entre os packages especializados. Existem dependências diretas de módulos legacy que limitam substituição independente: `servers → hosting`, `databases → hosting/servers`, facades Email/Settings → Maily, e Files legacy → rotas Filer. São dependências funcionais/compatibilidade conhecidas, não tratadas como bugs apenas por serem imports.

## Atualização e rollback independentes

Executado pelo [g40_update_lab.py](../../dev/g40_update_lab.py). Foram exportados com `git archive` os packages dos commits G40 de extração (`70d2f39`) e atualização (`23354f3`) para diretórios descartáveis. Para cada versão foi construída uma aplicação Flask nova, com SQLite sintética sob a `.venv`; o helper bloqueia chamadas de rede, processos externos e SQLite fora da sua pasta temporária.

| Fase | Activity | Resultado observável | Ticker | Resultado observável |
|---|---|---|---|---|
| Antes | 1.0.0 | página normal 200; `page=999` 200 | 1.0.0 | `missing_dependencies` não identifica inbound |
| Atualização isolada | 1.0.2 | página normal 200; `page=999` 404; render sem o filtro global legacy | 1.0.1 | `missing_dependencies` inclui `inbound_transport` |
| Rollback do package | 1.0.0 | regressa a `page=999` 200 | 1.0.0 | deixa de listar inbound |

O Core/host e os restantes packages ficaram fixos durante as três composições. A prova é de atualização do código executável por substituição do package em laboratório e reconstrução da app; não é hot reload, deploy, wheel install nem validação em CT. Os snapshots originais dos packages são recuperáveis pelos commits indicados no manifesto.

O ensaio exigiu preservar o shell `client_base.html` fornecido pelo host. A versão antiga precisa também do filtro legacy, o que levou à correção de Activity; o novo package não precisa desse filtro. Tentativas iniciais do helper falharam por import name Flask inválido, `%TEMP%` bloqueado e template base não configurado. O helper final corrige estes detalhes e o ensaio acima passou; não houve alterações aos services ou à configuração de rede.

## Ausência física e desativação

- Os testes do catálogo Core verificam Filer, Maily, SQL-Eler e Ticker ausentes por uma raiz de packages vazia; o Core continua a arrancar sem plugins ativos.
- `test_activity_package_absent_keeps_core_and_declared_peers_running` verifica ausência física de Activity com Core, Hosting, Servers e portal mantidos.
- G39 continua a demonstrar seleção/ausência lógica das 12 interfaces administrativas, dependências explícitas, seleção vazia e falha isolada de import.
- A ausência física das outras 11 implementações administrativas não foi demonstrada: continuam módulos Python root e parte dos consumers ainda as importa. Não remover arquivos para simular esta condição.

## Métricas G39 → G40

| Métrica | G39 | G40 | Evidência / limite |
|---|---:|---:|---|
| Interfaces administrativas selecionáveis | 12 | 12 | Grafo `_MODULES` e testes de seleção individual preservados. |
| Packages especializados no catálogo Core | 4 | 4 | Catálogo fixo; versões passam a vir dos manifests. |
| Packages administrativos opcionais próprios | 0 | 1 | `activity_plugin`; apenas Activity saiu do conjunto de handlers root. |
| Packages cujo código/métadados foram atualizados sem mudar Core | — | 2 | Activity e Ticker, ensaio before/update/rollback. |
| Packages com ausência física testada sem bloquear Core | 4 especializados | 5 incluindo Activity | 4 no catálogo e Activity com peers legacy; não cobre outras interfaces. |
| Imports opcionais diretos removidos de `clients.py` | 0 | 2 | `databases`, `email_manager`; capability injetada pela composição. |
| Imports de blueprints opcionais em `auth.py` | 0 | 0 | AST estática, igual a G39. |
| Registos diretos em `auth.py` | 0 | 0 | Continua a delegar o registo ao manager da composição. |
| Inicializadores diretos em `auth.py` | 0 | 0 | Lifecycle continua sob Plugin Manager. |
| Novas exceções específicas de plugin no Plugin Manager | 0 | 0 | Mudanças limitadas a catálogo fixed-trust e capability/template genéricos. |
| Packages wheel construídos/instalados | — | 0 | `setuptools`/`wheel` não estão na venv; não instalados automaticamente. |

## Validação e segurança

- Venv da worktree G40: Python 3.12.14; `pip check`: sem dependências partidas.
- `dev/test.ps1`: resultado final de 608 testes executados, 591 aprovados, 17 ignorados, 0 falhas/erros. Os 17 ignorados não contam como aprovados: 10 exigem Linux Engine/Filer e 7 são testes Email legacy desativados até reconciliação.
- A suite G9.3 aplica bloqueio de rede, subprocessos e SQLite externa durante os testes; fixtures são sintéticas. O helper update-lab instalou bloqueios próprios equivalentes.
- `git diff --check`: passou após alterações de código; será repetido no fecho documental.
- `pip check`: passou. Não houve instalação de dependências.
- As proteções existentes Maily, SQL, Filer e Ticker foram cobertas pela suite; nenhuma configuração operacional foi aberta. Nenhum CT, serviço, base real ou credencial foi usado.
- Os dez testes Linux Filer continuam pendentes e não aprovados. A wheel Linux/Windows não foi construída.

## Fronteiras e bloqueios remanescentes

1. **`clients.py` continua autoridade** e o módulo de clientes mistura rotas administrativas com identidade/contas. A separação de UI não autoriza tornar a autoridade opcional.
2. **Hosting/Servers/Databases** mantêm imports internos necessários a inventário, associações e schemas. Exigir contratos estáveis antes de os distribuir separadamente.
3. **Email/Settings** continuam a depender das facades Maily; Maily permanece um package independente no Core modular, mas o bootstrap legacy não é instalação independente.
4. **Files legacy** mantém ligação às routes do package Filer. Não remover nem substituir o motor G15.3 sem contrato de facade próprio.
5. **Support** continua no módulo legacy `support.py` e utiliza regras de conta de `clients.py`; Ticker apenas consome a porta/adaptador Core.
6. **`auth.py` permanece operacionalmente concentrado**: OAuth/configuração, sessão, rotas, monitoring e seleção legacy. A G40 não altera o bootstrap publicado nem tenta importar `auth.py` sem o ambiente sintético protegido.
7. **Distribuição:** Activity, Ticker e SQL-Eler têm `pyproject.toml`; Filer e Maily têm packages/manifests mas não têm `pyproject.toml` nesta base. Não foi possível validar wheel, install, upgrade de distribuição ou rollback de artefactos instalados; `setuptools` e `wheel` não estavam disponíveis na venv e não foram instalados.
8. **Ambiente:** os dez testes Linux Filer, diferenças POSIX de UID/GID/symlinks e paridade com a publicação continuam por validar.

## Parecer técnico

- **Independência contratual:** parcial/GO em Filer, Maily, SQL-Eler e Ticker através do contrato Core v1; GO condicionado para Activity via `ActivityReadPort`.
- **Independência funcional:** demonstrada para seleção/ausência e para as duas alterações executáveis observadas; não demonstrada para os restantes handlers legacy.
- **Independência de instalação:** parcial. Há fronteiras declarativas para cinco packages, mas wheel building/install não foi verificado e 11 interfaces permanecem root.
- **Independência de atualização:** demonstrada em laboratório para Activity e Ticker, com rollback individual e sem alterar Core/peers durante o ensaio.
- **Independência operacional:** NÃO VERIFICADA. Não houve deploy, CT ou ativação de adapters reais.
- **Segurança e preservação:** sem regressões demonstradas na suite sintética; 17 testes ignorados permanecem pendentes.
- **Publicação/paridade:** não avaliadas nem autorizadas.

A G40 cumpre a prova mínima de atualização independente e reduz uma dependência concreta no Core, mas **não declara o Dashboard totalmente modularizado nem pronto para substituição operacional**.
