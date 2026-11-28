# Resource Authorization: diagnóstico de falhas de estado

O contrato externo mantém a recusa fail-closed e o reason-code
`authorization_state_unavailable`. Para a causa operacional, o Core emite um
evento de log sanitizado com um marcador, uma etapa controlada e uma categoria
de allowlist:

- `resource_authorization_state_check_failed` para exceções dos validadores de
  conta, serviço, plugin, permissões e recurso;
- `resource_authorization_revalidate_failed` para exceções no fluxo do port;
- `resource_authorization_gateway_revalidation_failed` para falhas no caminho
  de revalidação do Gateway.

As etapas de live state incluem `permission_policy`, `account_status`,
`account_context`, `plugin_status`, `permission_declaration`,
`admin_authorization`, `service_associations`, `service_status` e
`resource_status`. O fluxo exterior distingue `identity_lookup`, `grant_lookup`,
`session_binding`, `live_state` e `audit_write`. As categorias são
`sqlite_error`, `timeout_error`, `storage_error`, `state_shape_error` e
`internal_error`. O log não contém mensagem ou argumentos
da exceção, IDs, referência de autorização, sessão, credenciais ou dados do
provider. O diagnóstico não altera a autorização: qualquer erro continua a
negar o pedido.

Para correlacionar uma tentativa operacional, procurar apenas esses marcadores
nos logs privados do serviço Core e recolher apenas `stage` e `category`. Não
exportar linhas brutas de log para tickets ou relatórios.
