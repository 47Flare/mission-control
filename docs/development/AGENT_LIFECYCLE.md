# Ciclo de vida dos agentes

## Registar um novo agente

1. Acorda com o integrador o nome funcional, o módulo, as fronteiras de escrita e as interfaces partilhadas, incluindo permissões e dependências.
2. Confirma que o nome da branch `agent/<nome>` e o caminho `worktrees/agents/<nome>` estão livres, incluindo referências e worktrees registadas. Comunica colisões ao integrador.
3. Após aprovação, cria a branch e a worktree dedicadas a partir do SHA completo aprovado pelo integrador. Regista a atribuição no [inventário](../agents/README.md) e cria o registo individual.
4. Confirma a branch, o HEAD, o estado Git e o acesso aos ficheiros. Valida que o ambiente de testes usa fixtures e regista o que foi efetivamente executado. Entrega segundo a [revisão central](INTEGRATION.md).

## Reformar ou substituir um agente

1. Regista o ponto de passagem com o [modelo de handoff](../agents/HANDOFF_TEMPLATE.md). Se a sessão terminou sem relatório, o integrador regista essa lacuna e recupera o que puder por inspeção em leitura. Preserva a branch, a worktree e os artefactos.
2. Atribui ao sucessor a mesma identidade funcional e a worktree existente. Confirma que o escritor anterior terminou e que só o sucessor tem autorização para escrever.
3. O sucessor abre a worktree e lê o `AGENTS.md` aplicável, a documentação do módulo, o registo individual e o último handoff.
4. Confirma a branch com `git branch --show-current`, o HEAD com `git rev-parse HEAD` e o estado com `git --no-optional-locks status --short --branch --untracked-files=all`. Identifica alterações preparadas, por preparar e ficheiros não rastreados. Compara com o handoff e preserva o que encontrar.
5. Retoma a missão do estado observado. O arranque da sessão é feito em leitura, sem reset, checkout, clean ou outra operação que possa destruir trabalho. Se a worktree estiver inacessível, inconsistente ou ainda tiver outro escritor, bloqueia a escrita e comunica o erro e o último estado verificável ao integrador.

O mesmo procedimento aplica-se após esgotamento de cota, perda da sessão ou encerramento da conversa. Usa os registos versionados e a evidência Git para reconstruir o contexto.
