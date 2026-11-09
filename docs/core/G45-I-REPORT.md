# G45-I — Relatório de integração contínua

## Resultado

- **Branch:** `integration/g45-continuum`
- **Worktree:** `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g45-inter`
- **Base G44:** `67ed73b2ad04d74a37f0a752ff9585bd24207788`
- **HEAD de código antes deste relatório:** `8aeaa3cdad7b212e317d0f7dd510a5141a13c176`
- **Entrega:** commits locais; sem push, publicação, contacto com CTs ou serviços reais.

A integração combina composição/paridade do Inter, autenticação Core do Forge, estado de indisponibilidade administrativa da shell do Vega e uma adaptação do teste HTTP para o runner sintético G9.3. O Plugin Manager e o loader G44 foram preservados. G46 não foi incorporada.

## Commits

| Papel | Commit de origem | Integração local |
|---|---|---|
| Inter — composição e snapshots | `2bc831ecbedf3488d70e1a3a7c834d36fe41c839` | `2bc831ecbedf3488d70e1a3a7c834d36fe41c839` |
| Forge G45-F | `88dde4096bb9cd0a46293bf8df3752c691d3531e` | `c014b2368ddbf9581a217228cc52c3c1bdd20256` |
| Inter — preservar endpoints duplicados na comparação | `535d11140d6b877f859a867fd30869a047829cd2` | `535d11140d6b877f859a867fd30869a047829cd2` |
| Vega G45-V | `2a3b07eb7deb23935535c63476cfb97f8af724b0` | `cf10c94` (ver SHA no Git) |
| Vega — correção do import Maily | `34f4228b09165e3d537a3f4afdd255947aac7d5f` | `b5ea101` (ver SHA no Git) |
| Inter — compatibilidade do teste com runner G9 | `8aeaa3cdad7b212e317d0f7dd510a5141a13c176` | `8aeaa3cdad7b212e317d0f7dd510a5141a13c176` |

O manifesto contém os SHAs completos, Git blob IDs e SHA-256 por cada um dos 22 ficheiros, e identifica explicitamente o único ficheiro adaptado byte a byte da fonte Vega: `tests/test_g45_admin_parity_http.py`.

## Alterações próprias de composição

- Criado comparador de snapshots de bootstrap legacy e modular: rotas, endpoints, métodos, políticas, CSRF de rotas Plugin Manager, módulos descobertos/ativos/desativados, dependências, configuração, inicializadores e navegação quando observável.
- As ferramentas usam os entrypoints de laboratório separados, `FLAREBO_LAB=1`, bloqueio de sockets/subprocessos e armazenamento sintético. As capturas JSON ficam em `devdata/g45-composition-parity/` (ignorado pelo Git).
- O comparador mantém diferenças concretas em vez de impor igualdade de números ou afrouxar políticas.
- Plugin opcional descoberto e configurado como desativado fica explicitamente diagnosticado como `disabled_by_configuration`, com fonte disponível e sem carregamento/importação do package.
- Corrigido o comparador para preservar endpoints distintos que partilhem o mesmo caminho e método, evitando perda de evidência em rotas duplicadas.

## Forge — autenticação

O commit Forge encaminha o OAuth legacy para `CoreOAuthFlow`, provider Authlib e lifecycle de sessão partilhados; preserva o resolver `clients.py`, a allowlist/subject do superadmin, os endpoints legacy e as verificações de conta existentes. A validação de audience exige o `client_id`.

**Limite:** apenas fluxo sintético. Não houve contacto com Google nem prova criptográfica real. A auditoria de origem identificou que o consumo de state num cookie assinado não é revogação atómica server-side entre callbacks concorrentes; não foi criado armazenamento paralelo.

## Vega — shell e indisponibilidade

A shell devolve estado 503 neutro, apenas em laboratório, quando dependências sintéticas opcionais (schema ausente ou serviço Maily indisponível) impedem uma página. O follow-up removeu o import direto de `maily.core_adapter`, para que instalação da shell não execute código opcional fora do loader verificado. Testes cobrem ausência/desativação sem import e erro sintético Maily. Outras exceções continuam a propagar-se; não se mascararam falhas gerais.

O teste HTTP foi adaptado para respeitar a raiz SQLite temporária do runner G9 e para reutilizar a aplicação legacy fixture sem registar rotas de novo nem contaminar testes posteriores. A adaptação restaura o snapshot sintético mesmo em falha.

## Comparação de composições

Resultado das capturas executadas nesta candidata:

| Dimensão | Diferenças observadas | Interpretação |
|---|---:|---|
| Rota/endpoint/método | 52 | Os bootstraps não têm paridade total; inclui diferentes superfícies e rotas de laboratório. |
| Policies do Plugin Manager | 0 | Não foi encontrada diferença nesta dimensão específica; não prova paridade de autorização de todas as rotas legacy. |
| Módulos/dependências | 16 | Todas correspondem a `initialize_on_startup`: legacy ativo (`true`), modular de laboratório desativado (`false`). |
| Lacunas CSRF nas rotas Plugin Manager | 0 | Medição limitada às rotas analisadas pelo comparador; não é prova global de CSRF. |
| Navegação | diferente | Legacy apresenta páginas não montadas no modular; modular apresenta Tickets laboratoriais. |

O relatório de paridade de Vega documenta exemplos concretos: monitorização/incidentes permanecem legacy-only; várias páginas administrativas respondem 503 no runner por ausência deliberada de schemas/ports sintéticos; SQL operacional não é montado; Tickets sintético está funcional. Este resultado não representa disponibilidade operacional nem equivalência com a publicação.

## Validação

Suite consolidada executada com `dev/test.ps1` no ambiente G9.3, Windows/Python 3.12.14:

- **666 testes executados**
- **649 aprovados**
- **17 ignorados**
- **0 falhas; 0 erros**

Os 17 ignorados foram mantidos separados dos aprovados: 10 testes Linux Filer continuam pendentes e 7 testes Email legacy permanecem desativados. O teste HTTP de paridade dirigido passou 4/4 após a adaptação. A suite completa inclui os testes de composição, autenticação Forge, shell opcional e Vega.

Não se executaram testes Linux, OAuth real, serviços externos, migrations operacionais, workers, escrita Filer ou SQL operacional. Não se alegou paridade total.

## Estado dos quatro plugins

Filer, Maily, SQL-Eler e Ticker mantêm as distribuições e o loader verificado de G44. G45 não alterou a lógica interna desses plugins nem ativou as operações que permanecem bloqueadas. A observação “plugin instalado/desativado” foi coberta ao nível do catálogo/Plugin Manager sem importar nem carregar o package.

## Riscos e trabalho pendente

1. **Paridade funcional parcial:** comparar e migrar as rotas ainda legacy, em especial monitorização/incidentes, com validação de handlers, policies e CSRF antes de alterar composição.
2. **Configuração sintética incompleta:** schemas opcionais e `MailyServices` não são fornecidos ao runner; 503 é deliberado e não deve ser tratado como erro operacional resolvido.
3. **State OAuth concorrente:** se necessário, avaliar um store de state de uso único com garantias atómicas sem duplicar identidade ou sessão; requer desenho e revisão próprios.
4. **Cobertura Linux:** executar os 10 testes Filer num laboratório Linux autorizado antes de qualquer afirmação de compatibilidade Linux.
5. **Email legacy:** os 7 testes ignorados continuam pendentes; nenhuma comunicação Stalwart foi testada.
6. **Localização:** labels não traduzidas reportadas na auditoria G44-A não foram alteradas; G46 foi excluída do âmbito.
7. **Auditoria Seth G44-A:** o parecer foi recuperado de thread Codex e não existe como artefacto versionado nesta worktree; o manifesto explicita esta limitação de proveniência.

## Parecer separado

- **Integração estrutural:** concluída localmente; deltas Forge/Vega seletivos mais composição própria.
- **Segurança sintética:** sem regressões demonstradas na suite solicitada; correção específica de import Maily testada. Não constitui revisão independente nova.
- **Preservação funcional:** endpoints e handlers legacy foram mantidos; comparador mostra diferenças e páginas sintéticas indisponíveis explicitamente.
- **Independência:** parcial. O registo passa pelo bootstrap/Plugin Manager existente, mas vários módulos reutilizam blueprints e inicializadores legacy.
- **Bootstrap modular:** demonstrado em runner isolado, com limitações de schemas/ports documentadas.
- **Publicação operacional:** não avaliada nem autorizada.

A candidata G45 é avanço de composição e observabilidade, não declaração de Dashboard totalmente modularizado ou pronto para substituir a aplicação publicada.
