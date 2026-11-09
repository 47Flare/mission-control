# G54 — Evidência Aegis de revogação de contexto

## Base e âmbito

- Base exacta: G53 `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`.
- Worktree: `integration-bo-g54-aegis`.
- Branch: `feature/g54-session-revocation-evidence`.
- Alterações: apenas `tests/test_g54_client_context_revocation.py` e este relatório.
- Runtime, `auth.py`, `clients.py`, migrations e testes existentes não foram alterados.

## Evidência sintética

O teste novo utiliza a composição Core-only de laboratório, a identidade OAuth fake finita, SQLite temporária e o blueprint Support já montado. Não contacta serviços externos, CTs ou fornecedores reais.

1. Uma mesma identidade sintética é usada em duas sessões HTTP independentes que seleccionam contas diferentes. A lista `/dashboard/tickets` mostra exclusivamente os tickets sintéticos da conta activa em cada sessão. Revogar a membership da conta A faz a landing responder exactamente `302 Location: /dashboard/select-account`; a sessão mantém `user_id` e `identity_id`, perde apenas os selectors de conta e a página de selecção apresenta CB, sem CA. O endpoint Support devolve exactamente 403; a sessão B mantém acesso apenas ao seu próprio ticket.
2. Uma delegação sintética de tickets permite seleccionar `(owner=CB, access=CA)`. Depois de a delegação ser revogada, a landing responde exactamente `302 Location: /dashboard/select-account`, a sessão continua autenticada e a selecção mostra o contexto directo CA, sem CB. `/dashboard/tickets` devolve exactamente 403.
3. A selecção é feita por POST: CSRF inválido recebe 403 e não altera a sessão; CSRF válido permite seleccionar apenas o par de contexto exposto pela autoridade Core.

## Validação

`dev/test.ps1` executado na venv local CPython 3.12.14, com o runner G9.3 e dependências instaladas da wheelhouse offline:

- Suite completa na revisão inicial G54: 829 executados, 812 aprovados, 17 ignorados, 0 falhas/erros.
- Depois de tornar a semântica HTTP explícita, os dois testes dirigidos passaram novamente (2/2), com `TEMP`, `TMP` e `TMPDIR` apontados para uma pasta temporária dentro da venv.
- `py_compile` e `git diff --check` passaram.
- Os 17 ignorados continuam separados: 10 testes Linux Engine/Filer e 7 testes Email legacy desactivados.
- Nenhum serviço real foi contactado; o runner bloqueou rede, processos externos e SQLite fora da sandbox temporária.

## Limites

Esta evidência demonstra revalidação entre pedidos no bootstrap sintético Windows e na rota Support seleccionada. Não prova OAuth Google, execução Linux, persistência/concorrência de produção, nem equivalência operacional do Dashboard. Os testes Linux e Email ignorados continuam pendentes.
