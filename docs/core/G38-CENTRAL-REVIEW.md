# G38 — Revisão e integração central

## Proveniência e método

- Base central G37: 186a786372e60c86565b07c59eb1184eb14a43fe.
- Origem: agent/seth-g38-modular-dashboard, implementação be29e7047b40bae03d1cfabe48f56d6f0b50e70d, documentação ac8f6618e7a191b549aef1af476fac598b26e5e8.
- Os dois commits são descendentes diretos da base G37. A integração foi seletiva por esses commits, seguida de adaptações localizadas para compatibilidade e para corrigir achados da revisão.
- O caminho histórico worktrees/integration-bo-g4 estava limpo, mas na branch de origem Seth. Para preservar essa worktree, a central foi aberta em worktrees/integration-bo-g4-g38, na branch integration/bo-g4.

## Revisão técnica

### Bootstrap e rotas

auth.py deixa de criar Flask diretamente, importar diretamente os módulos das 12 blueprints e chamar app.register_blueprint. Usa create_core_host_app e delega a montagem para mount_legacy_dashboard. A composição regista os mesmos objetos Blueprint dos módulos existentes; o Plugin Manager valida todas as rotas e métodos contra uma política explícita antes de inicializar fontes.

Os hooks existentes de proxy, redirecionamento, autorização de módulos e cabeçalhos permanecem no host. A identidade anónima das rotas legacy é tratada pelo hook de compatibilidade antes do guard Core; o guard Core valida CSRF antes da autorização da rota. Os handlers mantêm as verificações de recurso, associação e contexto.

### Achados e correções aplicadas

1. **Backups do cliente:** a origem exigia servers:view no manager, embora o endpoint esteja sob /dashboard/client/hosting/... e o controlo legacy exija hosting:view. Isto bloqueava contas com acesso individual de leitura a hosting sem acesso a servers. A política passou para hosting:view; a ownership continua verificada pelo handler. O teste test_client_backups_use_hosting_permission_not_servers_permission cobre este caso.
2. **Ordem dos backfills:** a origem associava migrate_client_permissions e migrate_user_accounts ao lifecycle de legacy-clients. A migração de permissões consulta tabelas de hosting, bases e email ainda não inicializadas nessa posição. Os backfills foram separados num lifecycle Core dependente de legacy-clients, legacy-hosting, legacy-servers, legacy-databases e legacy-email.
3. **Sinal laboratorial:** o adapter consultava app.config[FLAREBO_LAB], mas auth.py não transportava o sinal FLAREBO_LAB=1 do ambiente para a app. O bootstrap propaga-o apenas quando o valor é exatamente "1". Um teste com SQLite temporária confirma a execução depois dos schemas; outro confirma que o modo fechado não executa os backfills.
4. **Relatório fonte:** removida uma linha vazia extra no fim de G38-I-REPORT.md, assinalada por git diff --check. O manifesto central regista os hashes da fonte e dos conteúdos integrados.

## Matriz de independência

| Capacidade | Estado G38 central | Limite |
|---|---|---|
| Registo de rotas | Confirmado através do Plugin Manager para as 12 blueprints | Os objetos e handlers pertencem aos módulos legacy. |
| Políticas e CSRF | Confirmados por método; registo falha se faltar política | LegacyAuthorization continua a delegar em clients.py/support.py. |
| Lifecycle | Os inicializadores são chamados pelo manager, com dependências declaradas | Não há rollback de schema; inicializadores podem já ter efeitos quando outro falha. |
| Desativação individual | Não exposta pelo Dashboard legacy | mount_legacy_dashboard ativa um conjunto fixo completo; a alteração requer adaptação do composition root e verificação de dependências. |
| Ausência individual | Não demonstrada para módulos do Dashboard legacy | As fontes de composição fixas importam todos os módulos habilitados. |
| Atualização independente | Não demonstrada | A substituição de adapters/módulos ainda exige composição e testes conjuntos. |
| Plugins nativos Filer/Maily/SQL-Eler/Ticker | Preservados; a suite cobre os quatro em composição Core | Não passam a ser substituíveis em runtime pelo novo Dashboard legacy. |

## Pareceres separados

- **Integração estrutural: GO.** As rotas legacy são registadas pelo manager comum; os dois achados de política/lifecycle foram corrigidos.
- **Segurança: GO condicionado.** Testes sintéticos cobrem CSRF, permissões, trocas de conta, revogação e isolamento. Não houve auditoria de browser/OAuth Google nem execução contra serviços.
- **Preservação funcional: GO nos cenários sintéticos cobertos.** O acesso a backups segue a permissão legacy. Os módulos e handlers existentes foram reutilizados.
- **Independência dos módulos: parcial.** Registo e lifecycle estão centralizados; a composição ativa os módulos legacy em conjunto e estes mantêm dependências diretas.
- **Bootstrap modular: GO estrutural, NO-GO como bootstrap modular independente.** FLAREBO_BOOTSTRAP continua a ter legacy como default; auth.py continua a ser o composition root e dono do OAuth Google.
- **Publicação operacional: NO-GO / não avaliada.** Sem CTs, serviços, dados reais ou OAuth Google. Os backfills de permissões/contas executam apenas em modo laboratorial; qualquer ambiente que ainda dependa deles necessita de uma migração aprovada antes de adotar este código.

## Testes e limites

Suite completa via dev/test.ps1, Python 3.12.14 e wheelhouse Windows cp312 instalada numa .venv própria:

- 588 contabilizados.
- 571 aprovados.
- 17 ignorados.
- 0 falhas/erros; 0 falhas esperadas.
- Os 17 ignorados não contam como aprovados: 10 testes Linux Filer e 7 testes Email legados.
- pip check e git diff --check: aprovados.

As verificações usaram SQLite, utilizadores e configurações sintéticas, com guardas de rede, subprocessos e SQLite do runner G9.3. A composição não afirma rollback atómico de blueprints: uma exceção deve abortar o arranque e a instância Flask não pode ser servida.

## Alterações pendentes

- Continuam no auth.py as rotas próprias de login/callback/logout, OAuth Google/Authlib, hooks do host, navegação e composição.
- Os adapters fazem import lazy dos módulos legacy, mas não eliminam a dependência de clients.py, handlers, configurações e schemas comuns.
- A desativação individual não está disponível no Dashboard legacy.
- Não foi provada paridade com publicação nem executado qualquer ensaio operacional.
