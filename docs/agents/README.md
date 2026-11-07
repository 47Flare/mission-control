# Inventário dos agentes

Inventário inicial baseado na G5 e confirmado em leitura no início da G6. Os registos distinguem o estado Git observado das pistas históricas ainda por recuperar ou validar. A posse de escrita por uma sessão deve ser confirmada com o integrador antes de retomar trabalho.

| Agente | Branch | Registo |
| --- | --- | --- |
| Maily | `agent/maily` | [Maily](maily.md) |
| Filer | `agent/filer` | [Filer](filer.md) |
| Ticker | `agent/ticker` | [Ticker](ticker.md) |
| SQL-Eler | `agent/sql-eler` | [SQL-Eler](sql-eler.md) |
| Seth | `agent/seth` | [Seth](seth.md) |
| Terra | `agent/terra` | [Terra](terra.md) |

Os caminhos `worktrees/agents/<nome>` dos registos são relativos a `C:\Users\Montas\Documents\47Flare`.

Mantém os registos na worktree central por intermédio do integrador. O agente envia a atualização com a entrega ou passagem de testemunho, seguindo o [modelo](HANDOFF_TEMPLATE.md). Regista apenas referências, evidências e contexto técnico necessários. Exclui credenciais, sessões e dados de clientes. Consulta o [ciclo de vida](../development/AGENT_LIFECYCLE.md) para atribuições e substituições.
