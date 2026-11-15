# Servers Manager S05 — plano e resultado

Branch de trabalho: `feature/servers-manager`, base `2cf560a1492b6c5dd6a4800a67108078fce818b3`.

## Contratos consultados

- Plugin Contract v1.0 e Core API 1.1.0.
- Plugin SDK oficial e Core plugin composition, incluindo `core.account_directory`, `core.account_context`, Superadmin, CSRF e auditoria.
- Resource Registry v1, extensão Python in-process de `context.resources`, com scopes de leitura aprovados pelo host.
- Contratos de persistência/outbox e migrações do plugin S01–S04B. Não foi necessária alteração de schema.
- SQL Manager, Filer, SFTP Manager e Domainer: apenas manifestos, contratos e documentos públicos das respetivas branches/worktrees; sem imports, acesso às suas bases de dados ou alterações.

## Implementação

S05 consolida a apresentação administrativa: resumo dos contadores reais do inventário, filtros por texto/estado/ambiente/conta e, quando aplicável, anfitrião; relações navegáveis nas páginas de detalhe; mensagens PT/EN seguras para erros 400/404. O resumo conta pendências a partir das outboxes privadas do próprio plugin. Os dados são carregados da persistência existente, sem descoberta remota. As rotas continuam a exigir identidade Superadmin e os POST continuam protegidos pelo CSRF Core.

As consultas externas permanecem exclusivamente através do Resource Registry. Os testes de contrato usam `SQLiteResourceRegistry` real, associação de serviço Core efetiva, contexto de conta do consumidor e duas contas sintéticas. Não há migrações novas nem operações DEV/servidores reais.

## Limites externos

Ver [Interoperabilidade S05](servers-manager-interoperability-s05.md) para tipos/relações publicados, dados privados, consumidores e lacunas contratuais demonstradas.
