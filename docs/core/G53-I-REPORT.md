# G53 — Jornada de cliente no bootstrap Core-only

## Resultado

- Branch central: `integration/g53-client-journey`.
- Base congelada: G52 `ae6043d7d64a4b2db6088fd42251f64acf50bf3c`.
- Commit funcional de integração selectiva: `5d00714aee6b2b0cadbd46cb4175006daae538db`.
- G52 permanece preservada; a auditoria Seth read-only concluiu GO condicionado para desenvolvimento sintético e NO-GO operacional, de paridade total/substituição e publicação.
- G53 integra seletivamente a landing de cliente no Core-only lab, mais testes e relatórios independentes. O default legacy e as rotas existentes não foram alterados.
- Worktrees Nexus, Prism e Aegis partiram da mesma base G52 e ficaram limpas após entrega.

## Auditoria independente G52

Seth confirmou branch, SHA exacto `ae6043d7d64a4b2db6088fd42251f64acf50bf3c`, worktree limpa e 11/11 artefactos do manifesto sem divergências Git blob/SHA-256. Parecer: GO condicionado para desenvolvimento local/sintético; NO-GO OAuth operacional, paridade total/substituição e publicação. Não executou a suite; os 820/803/17/0 são resultado central do Inter. Findings relevantes: (P1) OAuth operacional continua fora do âmbito, e store Aegis permanece só de laboratório; (P1) journeys Prism não provam equivalência de providers/handlers OAuth nativos; (P2) seleção continua opt-in e o Dashboard habitual não injeta automaticamente o adapter; (P2) 17 testes continuam ignorados. G53 trata a lacuna de landing/composição, não altera OAuth operacional.

## Lacuna concreta

O modo `core_only_auth` G52 exercita callback/seleção através do blueprint Core, mas a factory não instala o shell modular no modo `include_legacy_dashboard=False`. Depois de selecionar conta, o POST redirecciona para `/dashboard/client/`, que não está montado nesta composição. G53 investiga e fecha este percurso de UI em modo Core-only/lab sem montar o portal legacy.

## Ownership

| Responsável | Branch/worktree | Paths | Resultado |
|---|---|---|---|
| Inter | `integration/g53-client-journey` / `integration-bo-g53-inter` | composição, relatório, manifesto, coordenação | integração selectiva, testes consolidados e revisão de risco |
| Nexus | `feature/g53-core-client-home` / `integration-bo-g53-nexus` | `core/dashboard.py`, `core/dashboard_shell.py`, `core/dashboard_lab.py`, teste novo e relatório | shell Core opt-in e landing `/dashboard/client/` sobre identidade/contexto existentes; sem rotas duplicadas/legacy |
| Prism | `feature/g53-client-home-http-evidence` / `integration-bo-g53-prism` | novo teste HTTP e relatório | observar redirect, conteúdo, conta activa, autorização, CSRF/revogação sem inferir paridade total |
| Aegis | `feature/g53-client-context-isolation` / `integration-bo-g53-aegis` | novo teste de isolamento e relatório | verificar que mudança/revogação de contexto não deixa resposta cross-account ou sessão indevida |

As três worktrees especializadas partem exactamente de G52 `ae6043d...`; paths sem sobreposição. Vega/Forge ficam sem tarefa nesta fatia porque o template já apresenta contexto/links e não se prevê alterar OAuth/session authority.

## Invariantes

- Shell/rota nova apenas numa composição explicitamente opt-in; defaults legacy preservados.
- `clients.py` continua autoridade de membership, account context e revogação.
- Usar o template modular existente quando compatível; não criar uma terceira navegação.
- Nenhuma alteração a `auth.py`, `clients.py`, handlers de domínio ou policies sem pedido ao Inter e justificativa técnica.
- Somente fixtures/SQLite sintética/test clients; sem Google, CTs, serviços, dados reais ou credenciais.
- A prova distingue rota disponível de funcionalidade operacional; os 17 testes ignorados permanecem separados.

## Integração e validação

| Frente | Branch / commit de origem final | Paths | Resultado |
|---|---|---|---|
| Nexus | `feature/g53-core-client-home` / `e2bd28af4ea218614633441aa9108ba7806518e5` | `core/dashboard.py`, `core/dashboard_lab.py`, `core/dashboard_shell.py`, teste e relatório | Opt-in estrito de laboratório/Core-only; landing reutiliza shell, identidade e contexto existentes. |
| Prism | `feature/g53-client-home-http-evidence` / `2810129770e07e1d0d5aaa6a7b94d24a2df4b1d7` | teste HTTP e relatório | Evidência da seleção, redirect, conteúdo, CSRF e recusa de anónimo/admin. A base G52 reproduziu 404; integração final passou. |
| Aegis | `feature/g53-client-context-isolation` / `4b849635c4fd61736d7302f1cf3fb4c23c517d79` | teste de isolamento e relatório | Dois contextos em sessões distintas; membership e delegação revogadas antes da landing não expõem contexto anterior. |

`dev/test.ps1` na central G53: **827 executados, 810 aprovados, 17 ignorados, 0 falhas/erros**. Os ignorados continuam pendentes: 10 testes Linux Engine/Filer e 7 testes Email legacy. Os três cenários Aegis passaram após corrigir a fixture para preencher `created_by`. `git diff --check` passou após a integração seletiva. Os três ficheiros runtime e os três testes correspondem byte a byte aos blobs aprovados; os três relatórios dos agentes foram aumentados com os resultados centralizados e ficam assinalados no manifesto como documentação adaptada.

### Limites e continuidade

Esta entrega demonstra apenas uma jornada sintética numa composição Core-only de laboratório. Não prova OAuth Google, persistência/concorrência operacional, compatibilidade de providers nativos, paridade total ou substituição do Dashboard. O `clients.py` continua autoridade de memberships, delegações e contexto; `_dashboard_data` continua dependente dos handlers existentes. A shell não fica ligada ao bootstrap habitual nem ao portal legacy. Os 17 testes ignorados não contam como aprovados.

Próximo: congelar a candidata G53 e pedir auditoria Seth read-only; iniciar G54 noutra worktree a partir do SHA congelado sem alterar G53, enquanto a auditoria decorre.
