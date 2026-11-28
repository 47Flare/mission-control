# Servers Manager — interoperabilidade S05

## Contrato e descoberta

O plugin fornecedor declara o Resource Registry v1 no manifesto 1.5.0. Um consumidor deve receber do host `context.resources` com scopes aprovados no catálogo privado (`resource_read_types` e `resource_read_relations`) e a sua permissão de leitura declarada. `discover`, `get` e `related` derivam a conta de `ClientContext` e revalidam autorização; listar ou descobrir não concede autorização para executar ações operacionais. O Registry é in-process e não oferece endpoint HTTP/REST nem listagem administrativa global.

Tipos publicados: `server`, `virtual_machine`, `container`, `hosting`, `site`, `directory`, `database_service` e `database`.

Relações publicadas:

- `servers-manager.virtual_machine.hosted_on_server`, `servers-manager.virtual_machine.hosted_on_virtual_machine`.
- `servers-manager.container.hosted_on_server`, `servers-manager.container.hosted_on_virtual_machine`, `servers-manager.container.hosted_on_container`.
- `servers-manager.server.hosts_hosting`, `servers-manager.virtual_machine.hosts_hosting`, `servers-manager.container.hosts_hosting`.
- `servers-manager.hosting.contains_site`.
- `servers-manager.server.has_directory`, `servers-manager.virtual_machine.has_directory`, `servers-manager.container.has_directory`, `servers-manager.hosting.has_directory`.
- `servers-manager.site.uses_directory`, `servers-manager.site.document_root`.
- `servers-manager.server.hosts_database_service`, `servers-manager.virtual_machine.hosts_database_service`, `servers-manager.container.hosts_database_service`.
- `servers-manager.database_service.contains_database`, `servers-manager.site.uses_database`.

Os metadados são limitados às allowlists declaradas no manifesto. Caminhos absolutos, nomes reais de bases, endpoints, portas, credenciais, tokens e chaves permanecem na persistência privada do plugin; não são devolvidos por descoberta do Registry. A administração continua Superadmin-only, com verificação no backend, CSRF Core nos formulários POST e auditoria via contrato do Core. A navegação declara papel Superadmin; o manifesto não cria autorização própria.

## Consumidores e contratos atuais

| Plugin | Estado confirmado | Limite e integração futura mínima |
|---|---|---|
| SQL Manager | O contrato operacional e a persistência são privados ao próprio plugin. O manifesto/contratos consultados não estabelecem ingestão idempotente de alterações no inventário Servers Manager nem scope de leitura consumidora confirmado para estes recursos. | O host deve aprovar scopes Registry. Para refletir criação/remoção operacional, falta contrato host-owned de publicação de eventos/intents confirmados ou provider Registry, com ID estável, origem, conta, serviço, idempotência, auditoria, tombstone/revogação, revalidação de autorização e reconciliação após falha. Sem esse contrato o inventário só é alterado administrativamente. Nenhuma operação SQL foi feita. |
| Filer | O documento G23 descreve `FileReadService`/transporte assinado para operações do Filer e autorização de ficheiros. Não existe uma capability aprovada que resolva um ID de `directory` Servers Manager para caminho privado. | Necessário resolver por ID estável + contexto de conta atual + permissão específica; falhar fechado; devolver apenas o caminho operacional mínimo ao backend do Filer, nunca ao browser/Registry; validar ownership/estado no momento da operação, auditar identidade/recurso/operação sem caminho completo e revalidar revogação. O Filer não lê a SQLite do plugin. |
| SFTP Manager 0.3.0 | A branch `feature/sftp-manager` define o port host-owned `plugin_ports["sftp-manager"]["hosting_target_resolver"]`, com `resolve(hosting_id, server_resource_id, account_id)`. O Registry fornece recursos/relações ativos, escopados à conta e permission indicada; não publica endpoint, fingerprint SSH, agente nem referência administrativa. O agente SFTP também não descobre esses dados. | A resolução geral continua dependente do host compor este port com uma fonte administrativa confiável dos destinos SFTP. O Servers Manager não tem estes campos semânticos: `management_port`/`management_protocol`/`ssh_fingerprint` descrevem gestão do servidor e não podem ser tratados como endpoint SFTP. Ver [`servers-manager-sftp-adapter-01.md`](servers-manager-sftp-adapter-01.md) para a interface, validações e dados que faltam. Não foram criadas contas/chaves nem alterados alojamentos. |
| Domainer | Os contratos de domínio incluem `domain` e relação `domainer.domain.hosted_on` para hosting, mas os conceitos legados `HostingRegistry`/`HostingAssignment` não têm migração pública comprovada para IDs Registry do Servers Manager. | Futuro import deve preservar IDs legados, assignments, histórico e conta; criar mapeamento estável domínio↔hosting por contrato; reconciliar, permitir período de compatibilidade e rollback. Migração deve ser executada pelo Domainer numa missão própria, sem partilha direta de SQLite. Não foram migrados dados reais nem alterado o Domainer. |

Não foi demonstrada integração operacional com estes plugins. Testes locais de interoperabilidade simulam um consumidor autorizado através do contrato Registry real do Core, não validam scopes aprovados numa instalação DEV.

## UI e manutenção

O resumo apresenta totais por categoria, estados ativos/arquivados e pendências efetivas das outboxes de sincronização. Pesquisa textual e filtros locais são aplicados apenas à listagem administrativa autorizada; contam com Core `account_directory`, sem cache/lista paralela de contas. Detalhes apresentam relações navegáveis existentes. A apresentação continua no Dashboard Atlas, PT/EN, responsiva e sem endpoints públicos novos. O comportamento de sincronização/reconciliação existente e as migrações S01–S04B foram preservados.

## S05 — navegação por cliente e IDs

O diretório oficial `core.account_directory` continua a ser a fonte dinâmica dos nomes e IDs das contas. Servidores e alojamentos agora ligam cada associação à página administrativa read-only do Core em `/dashboard/admin/core/accounts/<account_id>/infrastructure`; o destino é a projeção da conta no Resource Registry, não uma integração com Seth nem uma dependência de código do Core. Essa página permite regressar ao plugin através da navegação declarada pelo manifesto. A rota foi confirmada no Dashboard DEV em 28-11-2026.

As páginas de detalhe distinguem explicitamente `ID local (Servers Manager)`, o último `ID Registry conhecido` por conta e `ID da conta Atlas`. O Registry mantém identidades separadas por conta mesmo para um servidor partilhado. Os IDs conhecidos só aparecem se os registos ativos, associação e relação locais coincidirem e as outboxes correspondentes não tiverem pendências; o Core continua a autoridade sobre o estado efetivo da projeção. O filtro de alojamentos usa o anfitrião direto exato (`host_ref`) e compõe com conta, estado, tipo e pesquisa. IDs de cliente/comerciais distintos não existem nos contratos e modelos consultados; não são inventados nem copiados localmente. O ID de conta Atlas é a única identidade de conta apresentada.

Na verificação read-only DEV de 28-11-2026, a projeção Core da conta sintética B listou o servidor, alojamento e relação correta, mas marcou os recursos como `Indisponível` enquanto a outbox local estava limpa. A interface chama agora este campo `Outbox Registry (estado local)` para não o confundir com o estado efetivo Core. A inspeção administrativa do estado e o procedimento de recuperação limitado por conta estão documentados em [`servers-manager-registry-recovery-02.md`](servers-manager-registry-recovery-02.md).
