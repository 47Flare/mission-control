# Estado operacional do Mission Control

## Ambientes

- **Produto:** 47Flare Mission Control está em desenvolvimento, não em produção comercial.
- **Desenvolvimento publicado:** `https://47flare.com/dashboard/` é usado para testar e evoluir o produto. Pode receber alterações e publicações quando o utilizador as autorizar expressamente.
- **Laboratório local:** usa fixtures e dados artificiais; não é um ambiente isolado ao nível do sistema operativo.
- **Serviços partilhados:** os restantes serviços do node1 e as 15 demos WooCommerce do CT 47001 não fazem parte do âmbito normal do Mission Control.

## Regras de trabalho

- Priorizar desenvolvimento funcional e testes. Pequenas alterações ao ambiente publicado de desenvolvimento não exigem, por omissão, um processo de produção comercial.
- Preservar dados, clientes, autenticação, autorização e isolamento entre clientes.
- Manter uma branch e uma worktree por tarefa paralela. O GitHub privado `47Flare/mission-control` é a referência central do código; ambientes locais são áreas de trabalho.
- Publicar código ou alterações no ambiente de desenvolvimento apenas com autorização expressa aplicável. A publicação no GitHub não altera automaticamente o ambiente web.
- Não interferir nos restantes serviços do node1 nem nas demos WooCommerce. Operações destrutivas ou que afetem serviços partilhados exigem autorização específica.
- Não fazer merges para `main` ou `develop`, nem deployment, sem autorização. Não presumir que uma branch corresponde ao conteúdo atualmente publicado.

Consultar `AGENTS.md` para o fluxo de branches/worktrees e `SECURITY.md` para limites de dados, autenticação e serviços.
