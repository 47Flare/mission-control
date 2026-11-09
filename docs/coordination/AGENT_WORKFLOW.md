# Fluxo de trabalho dos agentes — G46

## Princípios

- Cada agente trabalha numa branch e worktree exclusiva, com SHA-base completo registado antes da escrita.
- Só o Inter altera a branch/worktree de integração. Especialistas entregam commits locais, relatório, lista de ficheiros, testes e limitações.
- Uma tarefa deve declarar objetivo, base, branch/caminho, ficheiros permitidos e proibidos, testes, critério de aceitação e restrições operacionais.
- Um ficheiro partilhado tem um único escritor por janela. Dependências são comunicadas antes de abrir outra frente que possa alterá-lo.
- O integrador revê deltas e hashes, incorpora commits seletivamente e executa a suite conjunta. Não se usa merge automático de branches históricas.
- A coordenação fica em mensagens e documentos versionados; não se cria serviço ou base de dados de coordenação.

## Papéis

| Agente | Responsabilidade | Regra de separação |
|---|---|---|
| Inter | Core de composição, paridade, integração e estado consolidado | Único escritor na branch de integração |
| Forge | Core, autenticação, identidade, sessões, OAuth e backend | Não altera shell/templates/pesquisa/catálogo do Vega |
| Vega | Dashboard, templates, navegação, pesquisa, catálogo, pins e localização | Não altera identidade/OAuth/sessões do Forge |
| Filer | Gestor de ficheiros, confinamento, HMAC e transporte | Não ativa leitura/escrita operacional sem missão própria |
| Maily | Email, settings e integração Stalwart | Operações reais permanecem fechadas sem autorização própria |
| SQL-Eler | SQL, autorização e providers | Providers operacionais permanecem desligados sem autorização própria |
| Ticker | Gateway de Tickets e transporte de correio | Workers e transportes reais continuam desligados |
| Terra | Infraestrutura e laboratórios autorizados | Não toca em CT/rede/serviços fora do âmbito explícito |
| Seth | Auditoria independente e segurança | Read-only durante auditorias; não desenvolve a candidata que audita |

## G46 confirmado

- Base comum de todas as frentes: `87be179dfcf3fb9c5d36c712ebe0eb8b2791eabe`.
- Integração: `integration/g46-continuum`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-inter`.
- Forge: `feature/g46-core-identity`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-forge`.
- Vega: `feature/g46-dashboard-parity`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-vega`.
- Seth auditou a G45-A em modo read-only e terminou com GO condicionado laboratorial.

## Capacidade nativa de coordenação

**CONFIRMADO:** listas de projetos/conversas, mensagens para conversas Codex existentes, leitura de respostas, consulta de estado e espera por conclusão foram usadas. As tarefas Forge e Vega foram executadas e devolvidas com commits, não ficaram apenas em prompts preparados.

**Limitação:** o projeto Codex “47Flare BO” está registado na pasta raiz `Documents\47flare`, que não é Git. A worktree foi criada explicitamente com Git no repositório de worktrees sob `Documents\47flare\worktrees`. Os agentes especializados criaram as suas próprias branches/worktrees seguindo caminhos e SHAs definidos. Não foi criado mecanismo externo nem se presumiu que uma mensagem, por si só, significasse conclusão: cada entrega foi confirmada pelo estado da conversa e pelo Git.

## Handoff obrigatório

Cada entrega comunica: nome do agente, branch, caminho da worktree, SHA-base, HEAD final, commits, caminhos, testes executados/resultados, trabalho não commitado, dependências, riscos e ações proibidas. O Inter regista a situação em `ACTIVE_MISSIONS.md` e atualiza o manifesto consolidado após integrar.
