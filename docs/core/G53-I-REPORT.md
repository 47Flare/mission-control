# G53 — Jornada de cliente no bootstrap Core-only

## Estado

- Branch central: `integration/g53-client-journey`.
- Base congelada: G52 `ae6043d7d64a4b2db6088fd42251f64acf50bf3c`.
- G52 permanece preservada e foi enviada a Seth para auditoria read-only.
- Este commit estabelece ownership e critérios; não integra alterações funcionais.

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

## Validação

Executar os testes dirigidos e `dev/test.ps1` na central após integração; `git diff --check`; manifesto de blobs/SHA-256; worktrees de origem limpas. Congelar SHA G53 e pedir auditoria Seth read-only; iniciar G54 noutra worktree durante essa auditoria.
