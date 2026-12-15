# Maily: associações administrativas no Resource Registry

## HTTP 503 de associação

O endpoint Superadmin de associação de domínio resolvia a conta por `core.account_context`, confirmava o serviço `maily.email` ativo e depois chamava `context.resources.register()`. Essa operação continua corretamente limitada ao contexto cliente selecionado. Como uma sessão Superadmin não tem sessão cliente, o Core recusava a operação com `client_context_required`; o Maily apresentava HTTP 503 e o log antigo reduzia o motivo a `operation_failed`.

O mesmo limite afetava a associação administrativa de caixas de correio existentes, revogação administrativa e criação de mailbox pelo fluxo Superadmin. Não é uma falha de transporte Stalwart, de quota ou de DNS.

## Contrato corrigido

O Maily usa `register_admin()`/`invalidate_admin()` quando a operação é explicitamente administrativa. Em cada chamada, o Core exige Superadmin autenticado, contexto da mesma conta re-resolvido, permissão `email:manage` declarada e autorizada, tipo Registry declarado, serviço Maily ativo e provider ativo. A invalidação só pode revogar e usa revisão esperada. Ações continuam protegidas por autorização de rota e CSRF.

As escritas de clientes continuam a usar `register()`/`invalidate()` com o contexto de sessão do próprio cliente. As associações não alteram a propriedade real no Stalwart; guardam referências a domínios/caixas observados e metadados mínimos no Resource Registry. Domínios usam o FQDN como chave externa estável e caixas usam o ID remoto observado, permitindo idempotência após reinício do pedido.

Falhas do Registry são registadas com código seguro allowlisted, correlation ID, fase e classe da exceção. O texto da exceção, referências remotas, endereços, tokens e conteúdo do provider nunca entram no log.

## Testes

`tests/test_maily_core_operations.py` valida registo de domínio e caixa por conta, replay idempotente, conflito de conta, autorização de serviço, logging sanitizado e preservação do fluxo de criação sob Superadmin. `tests/test_core_resource_registry.py` cobre contexto, permissão, identidade, serviço ativo, isolamento entre contas, auditoria, idempotência e revogação com revisão.
