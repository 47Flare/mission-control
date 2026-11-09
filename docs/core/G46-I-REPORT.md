# G46-I — Relatório da candidata consolidada

## Estado da candidata

- **Branch:** `integration/g46-continuum`
- **Worktree:** `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-inter`
- **Base G45:** `87be179dfcf3fb9c5d36c712ebe0eb8b2791eabe`
- **HEAD de código integrado:** `55fd1baa375cfc27dbba5ad985cc36f9c4114b78` (HEAD de código anterior à documentação G46)
- **Resultado:** commits locais; sem push, publicação ou alterações operacionais.

G46 reúne uma melhoria de observabilidade da composição, a validação de permissões canónicas no adapter Core, a localização PT/EN e a utilização de um catálogo único de ferramentas autorizadas no Dashboard. Não cria outro Core, Plugin Manager ou Dashboard.

## Capacidade de coordenação Codex

**CONFIRMADO:** as ferramentas nativas Codex permitiram listar conversas e projetos, enviar tarefas para conversas Forge e Vega existentes, observar o estado das tarefas e receber os resultados finais. Ambos os agentes concluíram commits nas suas branches e worktrees próprias; os seus estados Git foram verificados como limpos. A worktree do Inter também foi criada sobre o SHA G45.

**Limite observado:** o projeto salvo “47Flare BO” aponta à pasta `Documents\47flare`, que não é por si só um repositório Git. Por isso, a worktree G46 foi criada com Git na árvore `Documents\47flare\worktrees`, usando o repositório compartilhado de worktrees. As tarefas especializadas foram enviadas por mensagens nas conversas existentes, com branch, caminho, base, limites, testes e entrega definidos. Não foi criado um sistema próprio de coordenação.

## Agentes e proveniência

| Frente | Branch/worktree | Base | Entrega de origem | Integração G46 |
|---|---|---|---|---|
| Inter — composição | `integration/g46-continuum` / `integration-bo-g46-inter` | G45 `87be179…` | `c978b6b39a7c5ec625ed395fb7cf5b170d3a5338` | `c978b6b` |
| Forge — autorização Core | `feature/g46-core-identity` / `integration-bo-g46-forge` | G45 `87be179…` | `b3c9d3ffd5a84b9a24cf32de7ba6c602a11fc939` | cherry-pick `d2c8e84` |
| Vega — interface/paridade | `feature/g46-dashboard-parity` / `integration-bo-g46-vega` | G45 `87be179…` | localização `c1b623fd7c6d0f5afed0029d2f78b2328f21e0b5`, port `9d92532ec1b2c49d65e4e30208bce0da998693f6`; catálogo `d473e7bb567b52d47a0e9912e037d2d1d0e50a88` | cherry-picks `b95b302`, `55fd1ba` |
| Seth — auditoria independente G45-A | thread Codex Seth | G45 `87be179…` | parecer entregue em thread; não está versionado na G45 | lido e tratado nesta candidata |

Não foram lançadas tarefas a Filer, Maily, SQL-Eler, Ticker ou Terra: G46 não lhes atribuiu mudanças especializadas. As respetivas worktrees ficaram fora das alterações do Inter.

## Alterações do Inter

1. Snapshots de composição agora incluem apenas uma allowlist pequena de configuração host segura: modo laboratório, gates de diagnóstico Mail e flags seguras da sessão. `SECRET_KEY`, caminhos SQLite e configuração arbitrária nunca entram nos snapshots.
2. O comparador reporta diferenças dessa configuração e a saída resumida apresenta a respetiva contagem.
3. Um teste usa uma distribuição Ticker sintética com metadados e `RECORD` válidos cujo módulo falha imediatamente se importado. O loader verifica a distribuição, mas Core mantém o plugin instalado desativado, não chama o loader, não publica rota e mantém `/core/health`.
4. A comparação renovada mantém diferenças concretas entre legacy e modular; não impõe igualdade artificial.

## Integração Forge

`LegacyAuthorization.authorize` valida o formato canónico `module:action` antes do bypass de superadmin, também para chamadas diretas fora do guard do Plugin Manager. Permissões canónicas de plugins confiáveis continuam válidas. A identidade, membership, permissões, delegações e seleção de conta continuam nas autoridades `clients.py`/`support.py`; não foi criada nova store ou autoridade.

## Integração Vega

- Rótulos partilhados passam a ter pares PT/EN e os estados dos cartões descrevem disponibilidade da interface, inventário ou integração parcial sem afirmar a saúde do fornecedor.
- A indisponibilidade de laboratório continua em 503 bilingue, sem detalhe interno.
- Rotas de plugin só entram no catálogo depois da decisão Core e da confirmação de rota. O mesmo catálogo fornece menu, pesquisa, cartões e pins; uma decisão negada não pode reintroduzir a ferramenta através da lista administrativa mais ampla.
- Os testes sintéticos cobrem Superadmin, cliente, delegado, idioma, escaping e visibilidade de uma ferramenta de plugin nas superfícies comuns.

A proveniência do port Vega foi verificada por igualdade dos Git blob IDs entre os seis ficheiros da localização original `c1b623f` e o port `9d92532`. As alterações posteriores de catálogo e relatório vêm do commit `d473e7b`.

## Auditoria Seth G45-A

O Seth confirmou os 22 registos e hashes do manifesto G45 sem divergências, repetiu a suite e emitiu **GO condicionado para continuar validação laboratorial**. O loader passou no modelo testado; OAuth, sessões e shell continuam apenas com provas sintéticas. A localização reportada como pendente foi tratada nesta G46. O parecer não aprovou paridade total nem publicação.

## Testes e evidência

- Ambiente: Windows, Python 3.12.14, venv própria da worktree, dependências instaladas offline pelo procedimento G9.3.
- `test_composition_parity.py`: 6/6 aprovados.
- `test_core_plugin_catalog.py`: 13/13 aprovados.
- `test_installed_disabled_plugin_composition.py`: 1/1 aprovado.
- Suite integrada via `dev/test.ps1`: **678 executados, 661 aprovados, 17 ignorados, 0 falhas/erros**.
- Os 17 ignorados continuam separados: **10 testes Linux Filer** e **7 testes Email legacy**.
- Comparação legacy/modular após integração: 52 diferenças de rota/método/endpoint; 0 diferenças nas policies que o comparador associa ao Plugin Manager; 16 diferenças de inicializador; 3 diferenças na allowlist de configuração segura; diferenças de navegação para admin e cliente. `equal=false`.
- Os 16 deltas de inicialização correspondem a inicializadores legacy ativos e desativados no bootstrap modular de laboratório. Os três deltas de configuração são `CORE_LAB_AUTH_ENABLED`, `MAIL_LAB_UI` e `SESSION_REFRESH_EACH_REQUEST`. São diferenças observadas, não aprovadas automaticamente.

## Segurança, limites e pendências

- Os testes ocorreram no runner sintético. Não foram contactados Google, Stalwart, MariaDB, CTs ou outros serviços reais; não foram usados dados ou credenciais reais.
- O loader G44 não foi alterado. O teste novo cobre descoberta por distribuição instalada sintética em estado desativado; não é instalação das cinco wheels de produção. A G45-A/G44-A fornece evidência anterior sobre wheels locais; autenticidade do publicador continua não demonstrada.
- O estado de plugin desativado foi demonstrado no Core/Plugin Manager. O runner Dashboard modular ainda não tem configuração para representar o ciclo “instalado e desativado” nas suas telas.
- O state OAuth armazenado em cookie assinado não oferece consumo atómico server-side entre callbacks concorrentes. Não se alterou o contrato nesta G46.
- Auditoria persistente, revogação global de sessões e OAuth Google operacional exigem autoridade de persistência e revisão próprias; não foram implementados nem validados.
- Paridade não é total: rotas de monitorização/incidentes continuam ausentes no modular; alguns módulos retornam 503 no laboratório por falta de schemas/ports sintéticos. Isto não equivale a indisponibilidade do serviço real.
- Os testes Linux Filer e Email legacy permanecem pendentes.
- Nenhuma implementação de Filer, Maily, SQL-Eler ou Ticker foi alterada nesta G46; operações externas continuam protegidas.

## Parecer técnico

- **Estrutural:** integração seletiva concluída sobre G45, com worktrees especializadas preservadas.
- **Composição e configuração:** avançou com observabilidade sanitizada e teste real do estado “distribuição descoberta, plugin desativado”.
- **Core/autorização:** validação de permissão canónica reforçada sem duplicar autoridade.
- **Dashboard/localização:** localização e catálogo comum melhorados; paridade permanece parcial.
- **Segurança:** sem regressões demonstradas pela suite sintética; sem aprovação de OAuth, sessões ou serviços operacionais.
- **Pronta para auditoria independente:** sim, com os bloqueios acima explicitados.
- **Publicação operacional:** não avaliada nem autorizada.
