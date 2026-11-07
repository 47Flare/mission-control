# Fluxo de desenvolvimento

Aplica as regras do [AGENTS.md](../../AGENTS.md) e a [distinção entre laboratório e ambiente publicado](../development-status.md). O [inventário](../agents/README.md) identifica as atribuições e o [ciclo de vida](AGENT_LIFECYCLE.md) define como as transferir.

- Cada agente ativo usa uma branch e uma worktree exclusivas. O coordenador regista quem tem a escrita e o SHA completo aprovado para a missão. Só pode existir um escritor por worktree em cada momento.
- Antes de começar, confirma a branch, o HEAD, as alterações rastreadas e os ficheiros não rastreados. Trabalha no âmbito atribuído. Avisa o integrador antes de editar ficheiros partilhados com outra entrega.
- Submete cada entrega para [revisão central](INTEGRATION.md). Indica a base, os commits, os ficheiros afetados, os testes executados e os resultados, os riscos e as dependências.
- A escrita na branch de integração pertence ao integrador. A publicação nos CTs exige autorização própria e é coordenada separadamente. Os agentes dos módulos entregam código para revisão.
- Atualiza o registo de continuidade em cada marco e antes de ceder a escrita. Se houver risco de esgotar a cota, regista primeiro o estado Git, o trabalho local por preservar e o próximo passo seguro.

Para preparar a venv de cada worktree e testar com dados sintéticos, segue o [procedimento Python](PYTHON_ENVIRONMENT.md).
