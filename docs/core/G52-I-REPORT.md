# G52 — Jornadas autenticadas no bootstrap modular

## Resultado

G52 acrescenta um modo Core-only de laboratório para exercitar a seleção de conta através do blueprint Core existente, uma prova HTTP de callback OAuth sintético válido e journeys HTTP pareadas entre os bootstraps legacy e modular. Nenhum serviço operacional foi ligado.

- Branch: `integration/g52-continuum`.
- Worktree: `C:/Users/Montas/Documents/47flare/worktrees/integration-bo-g52-inter`.
- Base G51 congelada: `817402c89d7f33c8f9c6f05ba83d272259642e6b`; G51 continua intacta.
- Suite central G9.3, em Windows/CPython 3.12.14 e venv própria offline: **820 executados, 803 aprovados, 17 ignorados, 0 falhas/erros** (exit code 0).
- `git diff 817402c..HEAD --check`: passou depois da correcção das linhas em branco Prism.

## Entregas revistas e integradas

| Responsável | Commit de origem final | Integração central | Conteúdo |
|---|---|---|---|
| Aegis | `a6f8abc376b03c89f75e6dd8ef8942d29d992fe0` | `0179752c899d7424fe6dd934cbbbd0d78739902d` | Callback válido admin sintético, identidade/sessão, isolamento entre clientes e replay recusado; 2 testes e relatório. |
| Prism | `ac56b615988f0647c7bd3b05ee6186bb80769f41` | `0ef6cf63487e7bb68cc9834594973b6e2df8b7b1` + limpeza whitespace `8ec20cb17001ea84a131e4d7ac96f70af4a1315e` | Cinco observações HTTP de auth pareadas, incluindo callback válido sob flow sintético comum; 2 testes e relatório. Conteúdo final igual ao commit de origem corrigido. |
| Nexus | `8d761586d4d2cf06e0f8f172dfc5f3ac8d9edab9` | `a67264dcafd86ab3d68be50b26c16dfeb9767091` | Modo Core-only opt-in no `dashboard_lab`, com `LegacyAccountSelection` e flow finito injectados na factory existente; testes e relatório. |

As integrações foram selectivas e verificadas por Git blob. Não foi integrado o commit Nexus intermédio `6d0861f110eda23e7518de0e72ef6e8382479e09`, que tinha rotas de seleção reimplementadas manualmente; a versão final usa `core.auth_routes`. A branch especializada preserva os dois commits, sem reescrita do histórico.

## Comportamento demonstrado

- `core_only_auth` está fechado por omissão e exige `enable_synthetic_auth=True`, fixtures finitas e uma `synthetic_oauth_flow_factory` explícita. O modo não monta o portal legacy e evita colisões de URLs. A composição legacy por omissão não muda.
- A seleção de conta usa o `LegacyAccountSelection` e a autoridade existente `clients.py`; o blueprint Core fornece as rotas, guards e CSRF. Testes sintéticos demonstram seleção delegada, rotação CSRF e recusa após revogação de membership.
- Aegis demonstra callback admin sintético aceite uma vez, sessão isolada e replay recusado através do bootstrap lab existente com store SQLite temporária.
- Prism recolhe observações HTTP de quatro callbacks inválidos e um válido. No caso válido, o mesmo `CoreOAuthFlow` e provider sintético são injectados no caminho legacy e usados no modular; ambos respondem 303. Isto demonstra encaminhamento e transição HTTP sob flow artificial, não equivalência dos providers/handlers OAuth nativos.

## Testes e limites

Suite central: **820/803/17/0**. As três worktrees especializadas reportaram suites de base individuais **816/799/17/0** e testes dirigidos de cada frente: Nexus 2/2, Aegis 2/2, Prism 2/2. O total central acrescenta os três pares de testes ao G51. Os 17 ignorados continuam pendentes e separados: 10 testes que requerem Linux Engine/Filer e 7 testes Email legacy desactivados.

Seth auditou read-only a G51 exacta e confirmou 10/10 artefactos. GO condicionado para desenvolvimento sintético; NO-GO para OAuth operacional, paridade total/substituição do Dashboard e publicação. Não executou a suite na sua auditoria; os resultados acima são execução central do Inter.

G52 não demonstra OAuth Google, validade criptográfica de callback real, callback válido cliente, memberships reais, persistência/concorrência operacional, paridade total ou substituição do Dashboard. O flow Nexus é um fake de teste e não valida OAuth/state store. Aegis cobre apenas fixture admin no bootstrap lab existente. A selecção Nexus é opt-in na composição Core-only de laboratório; a composição Dashboard que monta o portal legacy mantém a sua autoridade e rotas actuais.

Não foram alterados `auth.py`, `clients.py`, handlers/policies legacy, serviços ou configurações operacionais. Não houve contacto com Google, CTs ou serviços reais, credenciais/dados reais, migrations operacionais, workers, push ou publicação.

## Parecer do Inter e continuidade

**GO condicionado para desenvolvimento local/sintético.** As duas lacunas de evidência/composição identificadas na G51 avançaram dentro do laboratório sem sobrepor as rotas legacy. **NO-GO** para qualquer conclusão sobre OAuth operacional, paridade total, substituição do Dashboard ou publicação. G51 permanece congelada. O manifesto G52 inclui SHA-256 e Git blobs de cada artefacto especializado e de documentação, excepto o próprio manifesto para evitar referência recursiva. A candidata é o commit que contém este relatório e manifesto final; o SHA exacto é o HEAD registado na entrega.
