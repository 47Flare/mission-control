# Maily 1.8.3 — associações administrativas no Resource Registry

## Causa da falha

O endpoint de associação Superadmin obtinha corretamente o contexto autorizado da conta e confirmava o serviço Maily ativo, mas usava a operação `context.resources.register()` que exige uma sessão de cliente selecionada. O Core recusava a operação com `client_context_required`, e o endpoint devolvia HTTP 503. A associação administrativa de caixas existentes e a revogação seguiam a mesma fronteira incorreta.

## Correção

Maily 1.8.3 usa as operações Core explícitas `register_admin()` e `invalidate_admin()` nos fluxos Superadmin. O Core volta a resolver o contexto da conta e revalida o papel Superadmin, a permissão `email:manage`, o tipo declarado e a associação ativa ao serviço Maily. As alterações continuam atrás da autorização de rota e CSRF.

As escritas de clientes continuam no `register()` normal. A chave externa de domínio é o FQDN validado; a chave de mailbox é o ID remoto já observado. Isso mantém o replay idempotente se a persistência local falhar ou o pedido for interrompido. Falha de gravação depois do registro tenta revogar a referência administrativa criada. Logs expõem apenas correlation ID, fase, tipo da exceção e código seguro allowlisted.

## Testes

`tests.test_maily_core_operations`, `tests.test_maily_core_m3`, `tests.test_maily_plugin` e `tests.test_maily_customer_storage` exercitam associação e revogação de domínio/mailbox, autorização por conta, replay, falha de persistência com compensação, caminho fail-closed sem capability Core e continuidade de operações de cliente.
