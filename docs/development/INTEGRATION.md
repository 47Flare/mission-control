# Integração central

A branch `integration/bo-g4` tem uma worktree dedicada em `C:\Users\Montas\Documents\47Flare\worktrees\integration-bo-g4`. A referência inicial foi `940cf581a856633b00ab6200d34ecc23c2aac65a`. O integrador comunica o SHA aprovado para cada ciclo.

1. **Entrega.** O agente indica branch, SHA inicial e final, commits a rever, caminhos afetados, testes e resultados, riscos, dependências e ordem de aplicação. Identifica trabalho local pendente no [handoff](../agents/HANDOFF_TEMPLATE.md).
2. **Revisão.** O integrador compara o delta com a base acordada e com as entregas concorrentes. Qualquer alteração ao Core, autenticação, autorização, associações, auditoria ou contratos comuns exige revisão central explícita. Combina a ordem de revisão e o responsável pelos ficheiros partilhados antes da integração.
3. **Validação.** Executa os testes relevantes e as regressões conjuntas em laboratório com dados sintéticos. Regista comandos, resultados e lacunas. Revê isolamento por conta, revogação, migrações em fixtures e compatibilidade com os módulos afetados.
4. **Integração aprovada.** Só o integrador incorpora o conjunto revisto. Regista a decisão, as evidências, os commits aceites e o SHA resultante. Uma suite aprovada por si só é insuficiente para autorizar publicação. Segue as regras do [ambiente publicado](../development-status.md).
5. **Atualização coordenada.** Comunica o novo SHA e a ordem de atualização. Cada responsável confirma o estado local e preserva alterações pendentes antes de atualizar a sua branch. O integrador coordena conflitos e regista exceções. Preserva o histórico partilhado e as referências antigas.

Para recuperar trabalho histórico, identifica primeiro a origem e a versão de cada bundle, patch ou pacote. Compara o delta em isolamento e submete apenas a parte revista. Uma semelhança com a release ativa exige confirmação documental antes de qualquer proposta de publicação.
