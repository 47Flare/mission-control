# G50 — Composição segura de autenticação e redução legacy

## Identificação

- Branch: `integration/g50-continuum`.
- Worktree: `C:/Users/Montas/Documents/47flare/worktrees/integration-bo-g50-inter`.
- Base: candidata G49 `02a30ebe63f267c4b0e40c5dbcfd2000d489cafe`.
- HEAD anterior à integração: checkpoint documental `1502148e7eb031c221e4255dba907f4bcc938bd7`.
- Estado desta candidata: integração local consolidada; pronta para auditoria Seth read-only após o commit final.
- G48/G49 e as cinco worktrees especializadas mantêm-se preservadas.

## Resumo executivo

G50 integrou seletivamente cinco entregas especializadas a partir da mesma base G49. A alteração de sessões evita apagar identidade e preferências quando um início/callback OAuth falha. A store SQLite do Core foi ligada apenas à autenticação sintética explicitamente ativada. Foi acrescentado um adapter de seleção de contas sobre a autoridade existente `clients.py`, um redireccionamento de utilizadores anónimos para login Core quando a rota existe e um comparador de evidência sintética para percursos de autenticação.

A suite consolidada passou com **802 testes executados, 785 aprovados, 17 ignorados e zero falhas/erros**. Os ignorados continuam a ser os 10 testes Linux Filer e 7 testes legacy Email; não contam como aprovados. O runner usou CPython 3.12.14 e as wheels locais autorizadas, sem acesso ao índice externo.

**Parecer de integração:** GO condicionado para desenvolvimento local e testes sintéticos. **NO-GO** para OAuth operacional, paridade total, substituição do Dashboard publicado ou publicação. A auditoria independente Seth cobre G49, não esta candidata G50; a auditoria G50 permanece pendente.

## Entregas integradas

Os 18 ficheiros abaixo foram copiados selectivamente a partir dos commits de origem. A comparação byte a byte confirmou correspondência exacta dos 18 conteúdos com os blobs aprovados. Os hashes SHA-256 e IDs Git finais estão em `G50-integration-manifest.json`.

| Responsável | Commit de origem | Conteúdo | Limite principal |
|---|---|---|---|
| Forge | `ddf5aafcfbd2ba9cc92a370813f83976ab53245b` | Rotas Core removem apenas contexto OAuth pendente em falhas; regressões de preservação da sessão e relatório. | Não altera `auth.py`, OAuth operacional, lifecycle comum ou configuração do host. |
| Aegis | `3206ec3e1fb397c9380d82279b9f4186ccc02696` | Bootstrap de autenticação sintética usa a store Core SQLite bound à sessão e prepara schema apenas sob opt-in de laboratório. | Não liga a store ao callback operacional; SQLite local não fornece HA entre máquinas. |
| Nexus | `b879080e98cf191f48dbbe5ea295b38fa7f0e94f` | `LegacyAccountSelection` delega utilizador, membership, grant, delegação e revogação a `clients.py`; testes e relatório. | O adapter não é registado automaticamente no Dashboard nem altera a composição Core. |
| Vega | `1f295967ac301746d0a3e27299a1db56cc2f9cb6` | A shell redirecciona anónimos para `/dashboard/login` apenas quando a rota GET está montada; teste e template. | Sem rota de login, mantém a resposta 401. Não prova paridade com o bootstrap legacy. |
| Prism | `b3e159b565204498aa6088e8048bbb058de44166` | Comparador de evidência para percursos auth e fixtures sanitizadas; relatório e testes de duplicados/rotas em falta. | Fixtures declaradas, sem execução de handlers Flask nem prova de transições reais de sessão/OAuth. |

## Revisão da integração

- A central começou limpa em `1502148`; as cinco origens estavam nas branches esperadas, limpas e descendentes da base exacta G49.
- O delta autorizado continha 18 paths. `git show <commit>:<path>` foi comparado com cada ficheiro copiado: 18/18 exactos, sem discrepâncias.
- `git diff --check` passou antes da suite consolidada.
- Não foram alterados `auth.py`, `clients.py`, `support.py`, configuração operacional, migrations operacionais, serviços ou worktrees de origem.
- Não foi executada ligação a Google, Stalwart, MariaDB, CTs ou outros serviços reais. Sem push, publicação ou deploy.

## Auditoria independente da base G49

Seth confirmou a candidata G49 em `02a30ebe63f267c4b0e40c5dbcfd2000d489cafe`, com worktree limpa. O primeiro carregamento do manifesto falhou por usar a propriedade JSON `files`; o manifesto usa `artifacts`. Após corrigir apenas o método de leitura, foi validada independentemente a lista inteira: **29 entradas, zero ficheiros em falta, zero divergências de Git blob e zero divergências SHA-256**.

Parecer Seth: **GO condicionado** para desenvolvimento local e integração sintética; **NO-GO** para OAuth operacional, paridade comprovada/substituição e publicação. Seth não executou `dev/test.ps1` na auditoria G49 e manteve os 17 testes por executar visíveis. O Inter executou a suite G50 consolidada, descrita abaixo. O parecer G49 não é uma auditoria desta candidata G50.

## Validação consolidada

- Runner: `dev/test.ps1` (G9.3), na worktree central G50.
- Python: CPython 3.12.14.
- Dependências: instalação isolada numa `.venv` local, a partir da wheelhouse `win-amd64-cp312`; 17 wheels presentes e `pip check` sem requisitos quebrados.
- Resultado: **802 executados / 785 aprovados / 17 ignorados / 0 falhas / 0 erros**.
- Os 14 testes adicionais relativamente à suite G49 cobrem Forge (2), Aegis (3), Nexus (4), Vega (2) e Prism (3).
- `git diff --check`: passou.
- Os 10 testes Linux Filer e os 7 testes legacy Email continuam por validar. Não foram contados como aprovados.

## Estado funcional e limites

| Área | Estado demonstrado | O que continua por provar |
|---|---|---|
| Sessões Core | Falhas de início/callback deixam intacta uma sessão autenticada e limpam apenas o contexto OAuth pendente, em testes sintéticos. | Comportamento do provider operacional, callbacks externos e integração com o host real. |
| OAuth state | Store persistente e bound à sessão exercitada no bootstrap sintético quando `enable_synthetic_auth=True`; a composição normal não a cria. | `auth.py` continua sem a store atómica; não há aprovação de OAuth operacional. |
| Seleção de conta | Adapter Core revalida contextos por `clients.py`, incluindo membership, conta activa e delegação/revogação, em testes sintéticos. | Adapter ainda não é injetado automaticamente no Dashboard; não há paridade HTTP real de selecção. |
| Login modular | Redireccionamento guest condicionado à existência da rota Core; acessos autenticados Superadmin/cliente mantidos em testes. | Sem equivalência completa de conteúdo, cookies e sessão com o legado. |
| Paridade auth | Comparador mantém dimensões e rotas em falta distintas e rejeita chaves duplicadas. | Fixtures não executam apps/handlers nem demonstram transições de sessão ou OAuth. |
| Plugins/serviços | Comportamento herdado G49 continua protegido na suite sintética; G50 não activou operações externas. | Estado operacional, instalação em Linux e publicação não avaliados/aprovados nesta geração. |

## Continuidade

G50 fecha um checkpoint local consolidado, não a Operação Libertação Total. A próxima geração deve integrar o adapter de conta apenas através de uma composição host explícita, provar os percursos por HTTP com sessão e CSRF reais de teste, e reduzir dependências legacy sem duplicar a autoridade `clients.py`. A auditoria independente G50 deve receber o SHA final, separado desta auditoria G49. As diferenças intencionais e os 17 testes ignorados mantêm-se abertos até haver evidência específica.

Sem push, publicação, deploy, alterações de CT/infraestrutura, serviços reais, dados de clientes ou credenciais.
