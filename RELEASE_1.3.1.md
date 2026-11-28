# Backup Manager 1.3.1

## Alterações

- Adapta todos os eventos do plugin ao envelope de auditoria Core V1.
- Remove IDs brutos de conta/site/artefacto, serviços e datas do payload de auditoria; IDs de recurso são pseudonimizados com SHA-256 truncado conforme o campo `resource_hash`.
- Usa apenas reason-codes estáveis da allowlist Core; nunca usa texto de exceções ou nomes de classes como códigos.
- Regista recusas internas de identidade, listagem, criação, histórico, download, revogação e tentativas sem associação válida.
- Mantém resposta `404` indistinguível para artefacto inexistente, expirado, revogado ou de outra conta; a auditoria de tentativa usa o reason-code genérico `resource_not_found`.
- A tarefa de limpeza regista uma contagem agregada de expirações, sem expor conta ou IDs.

## Validação

- `tests/test_backup_manager_audit_contract.py`: cinco testes de envelope, allowlist, pseudonimização, recusas, revogação e expiração agregada.
- Sink Core V1 real: oito eventos aceites e persistidos em SQLite temporária.
- Core Audit Center real: oito eventos encontrados na consulta filtrada por `backup-manager`.
- A base de teste confirmou que os IDs de recursos não foram persistidos em claro e que a conta ficou atribuída por hash.
- Não foram repetidos testes de ZIP, MariaDB ou executor.

## Limites

- A consulta em Central de Logs foi feita pelo `CoreAuditCenter` real contra uma base SQLite temporária. A prova visual autenticada na instalação DEV exige uma sessão Superadmin legítima e não foi necessária para a validação do sink.
- A prova visual E2E do download de cliente permanece independente e pendente de sessão legítima de cliente sintético.
