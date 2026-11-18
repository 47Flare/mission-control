# 47Flare Mission Control

O SQL Manager 0.7.0 acrescenta o motor independente de leases Signon, a fronteira HTTP mTLS e os scripts PHP de integração com o phpMyAdmin 5.2.3. Arquitetura e estado de integração estão em [`docs/SQL_MANAGER_PHPMYADMIN.md`](docs/SQL_MANAGER_PHPMYADMIN.md); a interface host-owned do broker está especificada em [`docs/SQL_MANAGER_SIGNON_BROKER_V1.md`](docs/SQL_MANAGER_SIGNON_BROKER_V1.md). O contexto Superadmin 0.6.3 permanece em [`docs/SQL_MANAGER_SUPERADMIN_CONTEXT.md`](docs/SQL_MANAGER_SUPERADMIN_CONTEXT.md); o histórico funcional da versão 0.5.0 está em [`docs/SQL_MANAGER_M7_SSH.md`](docs/SQL_MANAGER_M7_SSH.md).

O 47Flare Mission Control está em desenvolvimento, não em produção comercial. `https://47flare.com/dashboard/` é o ambiente publicado de desenvolvimento usado para testar e evoluir o produto. O estado publicado nesse endereço não representa, por si só, uma produção comercial.

O GitHub privado `47Flare/mission-control` é a referência central do código. O código no ambiente publicado pode diferir das branches: confirmar a referência e o estado do ambiente antes de publicar. Uma publicação de desenvolvimento expressamente autorizada não é equivalente a alterar serviços partilhados do node1.

A aplicação usa Flask, SQLite, Google OAuth e integrações específicas de monitorização e inventário. `dev/run_local.py` fornece pré-visualização em loopback, com SQLite temporária, dados fictícios e serviços simulados. `tests/` fornece regressão e testes de segurança da pré-visualização; `migrations/` contém o esquema de referência extraído dos inicializadores, não um sistema de migrações por versão.

Para instalação, execução, testes e colaboração com worktrees, consultar `AGENTS.md`. O estado e os limites operacionais estão em `docs/development-status.md`. Antes de fazer commit executar `python dev/check_secrets.py --staged`; uma análise automatizada reduz risco mas não demonstra ausência absoluta de segredos. Rever também o diff e os nomes dos ficheiros.

## Validação inicial

## Email Manager: operações bloqueadas

O catálogo de email é exclusivamente experimental e de consulta. Criação, suspensão, reativação, eliminação, aliases e encaminhamentos estão desativados no backend, mesmo em modo de laboratório. Dados anteriores não constituem observações confirmadas e são apresentados como desconhecidos. A opção `FLAREBO_LAB` não ativa um fornecedor real.

Antes de reativar operações é necessário implementar e testar uma máquina de estados persistente com identificador idempotente, intenção transacional, estado observado separado, confirmação independente, estado desconhecido em timeout, reconciliação antes de nova tentativa, bloqueio de operações incompatíveis, verificação de associação após revogação, auditoria transacional e recuperação após interrupção. É também necessária validação rigorosa de aliases e destinatários, migração aditiva, testes concorrentes reais e revisão de segurança. Nenhuma destas capacidades está concluída nesta versão; não integrar como gestor operacional.

Foram executados 37 testes automáticos locais com fixtures e dados artificiais, incluindo autenticação simulada, migrações, isolamento, transações e bloqueio de ligações/subprocessos. A pré-visualização de administrador e cliente abriu em loopback. As dependências da validação foram disponibilizadas localmente; a instalação limpa com `requirements-dev.txt` requer acesso ao repositório de pacotes Python. Não foi feito teste Google real neste ambiente.

## Gestão SQL — estado da Missão 9C

O catálogo continua disponível para consulta e associação. As operações SQL estão desativadas incondicionalmente: nenhuma configuração ou função injetada as ativa. Não foi encontrado um ambiente SQL descartável cujo isolamento pudesse ser comprovado; não houve validação contra MariaDB ou MySQL. Os registos de operações anteriores não comprovam o estado de um servidor e não são apresentados como resultados confirmados.

Antes de qualquer futura ativação é necessário desenvolver e rever um executor de operações enumeradas e isolado por mecanismos independentes da configuração da aplicação, com identidade e destino exclusivos de laboratório. A implementação terá de persistir intenção e identidade do proprietário, serializar pedidos, revalidar autorização imediatamente antes de executar, distinguir resultado desconhecido de falha e reconciliar o estado observado antes de repetir. A alteração de propriedade não deve permitir continuação automática. São também necessários testes reais em instância descartável, tratamento de credenciais, migração versionada revista, e testes de concorrência e falhas de auditoria. Não integrar ou publicar esta funcionalidade como gestão SQL operacional.

Pontos de integração sujeitos a conflito: `databases.py`, `templates/database_detail.html`, `templates/databases.html`, `static/preferences.js` e `migrations/current_databases.sql`. A referência de esquema não autoriza migrações em produção.
