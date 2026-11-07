# Maily

Registo inicial G6. O estado abaixo foi confirmado na abertura da missão. As referências históricas devem ser recuperadas ou validadas antes de qualquer entrega.

- **Responsabilidade** — Email, Settings e integração Stalwart.
- **Branch e worktree** — `agent/maily`, `worktrees/agents/maily`.
- **SHA inicial e último HEAD confirmado** — `940cf581a856633b00ab6200d34ecc23c2aac65a`. Estado Git limpo na verificação G6.
- **Objetivo de continuidade** — Comparar as fontes de Email e delimitar a consolidação. Implementação ainda por atribuir.
- **Concluído** — Worktree criada e validada na G5.
- **Trabalho pendente e referências** — G3.1 identificou o bundle de consolidação em `a340440` e a referência histórica `44292a2`. Recuperação e comparação pendentes.
- **Orientação para revisão e justificação** — Confirmar a origem dos deltas e o manifesto da release antes de propor integração, para preservar o hotfix de Email.
- **Testes e resultados** — Verificação Git concluída. Testes funcionais não executados na G6.
- **Bloqueios** — Equivalência com a release e cobertura do hotfix por confirmar.
- **Ficheiros importantes** — `email_manager.py`, `auth.py`, `tests/test_email_manager.py`.
- **Próximo passo seguro** — Inventariar os commits do bundle em ambiente de revisão isolado e comparar com `44292a2`.
