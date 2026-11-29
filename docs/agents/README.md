# Agentes, worktrees e handoffs

Este índice é um diretório de documentação e especializações, não um inventário de execução em tempo real. A atribuição, branch, worktree, HEAD e estado sujo mudam por missão. Confirma-os na conversa/handoff e em `git worktree list --porcelain` antes de tocar numa árvore.

## Diretório de especializações

| Agente/área | Referência local | Especialização usual |
|---|---|---|
| Atlas/Core (inclui missões anteriormente atribuídas a Terra) | [Terra](terra.md) | Core, identidade/auth, host adapters, composição, Gateway e operações Core. O responsável efetivo depende do handoff. |
| Seth | [Seth](seth.md) | Dashboard Shell e experiência visual. |
| Maily | [Maily](maily.md) | Plugin e integração de correio. |
| Filer | [Filer](filer.md) | Agente/contratos de armazenamento de alojamentos. |
| Ticker | [Ticker](ticker.md) | Plugin de suporte. |
| SQL-Eler | [SQL-Eler](sql-eler.md) | Projeto SQL-Eler; não confundir automaticamente com o plugin SQL Manager. |
| Domain Watcher | A branch do plugin e o handoff atual | Monitorização de domínios/DNS. |
| Servers Manager | A branch do plugin e o handoff atual | Servidores, sites, alojamentos e métricas. |
| SFTP Manager | A branch do plugin e o handoff atual | Acessos SFTP limitados a recursos/bindings. |
| SQL Manager | A branch do plugin e o handoff atual | Administração SQL e integração phpMyAdmin. |
| Backup Manager | A branch do plugin e o handoff atual | Backups/arquivos autorizados. |
| MCP Server | A branch do plugin e o handoff atual | Contrato e ferramentas MCP em evolução. |

As referências nas colunas não provam que a worktree exista, esteja limpa, publicada ou atribuída neste instante. Consulta o respetivo ficheiro de agente como contexto adicional; prevalecem missão atual, branch verificada e handoff explícito.

## Regras de handoff

- Usa [HANDOFF_TEMPLATE.md](HANDOFF_TEMPLATE.md) e regista branch, commit, artefacto/hash quando aplicável, testes, runtime/release confirmados, limitações e próximo passo.
- Não coloques passwords, tokens, cookies, chaves, recibos Gateway ou payloads privados em handoffs.
- Antes de continuar, verifica worktree/branch e alterações não guardadas. Não apagues nem sobrescrevas trabalho de outro agente.
- Mantém os documentos técnicos específicos de plugin e release com o responsável do componente, mas liga-os a partir do [guia central](../ECOSYSTEM_GUIDE.md).

`docs/coordination/ACTIVE_MISSIONS.md` e inventários antigos são históricos e podem estar desatualizados. O estado de atividade é dinâmico e não deve ser inferido apenas do nome de um branch.
