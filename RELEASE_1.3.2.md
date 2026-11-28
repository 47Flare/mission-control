# Backup Manager 1.3.2

## Alterações

- Histórico de cliente distingue backup individual de backup completo e mostra os sites incluídos em cada arquivo.
- Apresenta estado, data de geração, tamanho, número de bases e data/hora UTC de expiração.
- Informa que arquivos expirados ou revogados deixam de aparecer no histórico ativo e que links antigos deixam de funcionar.
- Expiração detetada na revalidação do link responde `410 Gone` com mensagem localizada. Artefactos revogados, de outra conta ou desconhecidos continuam a partilhar `404` e uma mensagem genérica.
- Mensagens de erro PT/EN explicam recusas de autorização, quota, limites, concorrência e indisponibilidade.
- Mantém executor, MariaDB, contratos Registry e políticas de autorização sem alterações.

## Validação focada

- `tests/test_backup_manager_ux.py`: 2 testes verificam a renderização do histórico individual/completo e mensagens localizadas.
- `tests/test_backup_manager_audit_contract.py`: 5 testes verificam recusas, incluindo expiração `410`, tentativa de outra conta `404` e texto indistinguível.
- A aceitação dos eventos pelo sink Core real e a consulta à Central de Logs foram validadas na missão MC-BACKUP-AUDIT-FIX-02; não foram repetidas porque esta release não altera auditoria.
- Não foram repetidos testes de ZIP, MariaDB ou executor.

## Limite

- A QA visual autenticada continua pendente de sessão legítima de cliente. A apresentação foi verificada pelo endpoint/plugin e templates com dados sintéticos.
