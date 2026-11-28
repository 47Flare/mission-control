# Resource Authorization revalidation diagnostics — DEV release

**Code commit:** `93012432c9de6f9a25974ff1eb8f84f9cac47cbc`
**Branch:** `feature/mc-resource-revalidate-01`
**Release:** `atlas-resource-revalidate-01-9301243`

## Diagnóstico e correção

A release anterior fazia `revalidate()` devolver apenas `False` tanto para recusas esperadas como para exceções e não auditava essas decisões. A auditoria disponível antes da mudança continha apenas emissões e revogações explícitas; por isso não permite reconstruir qual condição falhou nas tentativas A/B passadas.

Não reproduzi uma falha de autorização para um grant válido em contexto sintético: emissão seguida de revalidação funciona para A e B quando a conta, recurso e sessão correspondem. Mantém-se a recusa para bindings errados, revogação, expiração e estados inativos. Não havia evidência para remover ou contornar qualquer verificação. A alteração publicada dá uma causa sanitizada à próxima recusa e mantém o retorno `bool` do contrato.

Cada decisão `revalidate()` é agora auditada na tabela host-owned e no AuditSink com ator/conta/recurso em hash e um reason code, por exemplo `identity_mismatch`, `session_binding_mismatch`, `account_context_invalid`, `resource_mismatch`, `operation_mismatch`, `service_association_changed`, `authorization_revoked`, `authorization_expired` ou `authorization_state_unavailable`. Referências opacas, IDs em claro e texto de exceções não são registados. Não há alteração de schema, API do plugin ou política.

## Testes e publicação

- 61 testes Core focados aprovados: Resource Authorization, Application Gateway, composição standalone e SFTP host.
- Cobertura sintética inclui revalidação válida em A/B, isolamento cruzado, identidade/operação/recurso/sessão incompatíveis, revogação, expiração, conta/contexto, permissões, plugin, serviço e estado do recurso.
- `py_compile` e `git diff --check` passaram. Candidate import/preflight carregou o mapa autorizado SQL e confirmou as quatro operações existentes.
- A candidata foi clonada da release ativa `atlas-mc-client-access-sftp-multiprofile-02-31ea2c7`; só `core/resource_authorization.py` foi substituído. SFTP, Plugin Manager e configurações privadas foram preservados.
- Após promoção: Core e worker `active`, `NRestarts=0`, HTTPS `/core/health` 200. Oito plugins Desired=Applied=true, composição `7ba287a67589`: backup-manager 1.3.0, core2-reference 1.0.0, domain-watcher 0.2.5, maily 1.7.3, servers-manager 1.5.7, sftp-manager 0.3.0, sql-manager 0.7.19, ticker 1.4.3.
- `plugins.json` e `application-gateway.json` mantiveram os hashes validados antes da promoção. Nenhuma base comercial foi consultada ou alterada.

O motivo exato das tentativas reais anteriores continua desconhecido. O agente SQL Manager recebeu esta release para repetir A/B e consultar o novo reason code; esta nota não declara o phpMyAdmin validado nem a integração SQL concluída.

## Backup e rollback

Backup online prévio, em diretório privado com modo 0700 e ficheiros 0600:

`/opt/47flare-core-standalone/private-backups/mc-resource-revalidate-01-20261127T235955Z`

As 12 SQLite passaram `PRAGMA integrity_check` e `PRAGMA foreign_key_check`. Não houve migration; para rollback de código, manter as SQLite atuais.

Rollback symlink:

`/opt/47flare-core-standalone/current-rollback-atlas-resource-revalidate-01-9301243`

Aponta para `atlas-mc-client-access-sftp-multiprofile-02-31ea2c7`. A promoção usou o lock `plugin-operations.lock`, troca atómica de `current`, restart apenas de Core e worker e rollback automático caso os serviços/health falhassem.
