# Log Viewer — estado de integração

Plugin independente dirigido ao Plugin Contract v1.0 / Core API 1.1.0, Resource Registry v1, Administrative Read Context v1, Service Entitlements v1 e Plugin Audit v1 (MC-LOGS-02). A release Core ativa verificada é `atlas-log-viewer-host-agent-a36642b` (source commit `a36642b490454538c1255348118dcbfe6df180ee`). Contém os contratos genéricos e o bundle host-owned específico descrito em `docs/core/LOG_VIEWER_HOST_CONTRACT_V1.md` na branch `feature/mc-log-viewer-host-01`.

O Core da release está ativo, mas o catálogo host-owned observado ainda não contém a distribuição `log-viewer`, os seus port keys/scopes, associação de serviço ou grants. Também não existe configuração operacional `log-viewer-host.json`, certificado mTLS nem binding sintético do agente; a leitura remota não foi ativada. O pacote não foi instalado nem ativado.

## Fronteiras de confiança

- Clientes: `context.resources.discover/get("hosting", permission="log-viewer:view")` revalida conta e autorização por recurso; o plugin só chama a porta do agente depois de validar o recurso.
- Superadmin: usa `core.account_directory.for_plugin("log-viewer", ("admin:accounts:view",)).list_active()`, resolve a seleção através de `core.account_context(account_id)` e passa o contexto devolvido ao Registry, Entitlements, leitor e auditoria. O `account_id` da query é apenas um seletor e nunca prova autorização.
- Fontes: obtidas de `source_registry` privado, configurado pela administração; fonte sem definição válida é recusada. Definições não podem transportar `path`, nome de ficheiro, comando ou shell.
- Leitura remota: consome exclusivamente `context.services.plugin_ports["log-viewer"].agent.read_page(...)` e `.source_registry.sources_for_resource(resource)`, com `account_context` propagado. O Core revalida recurso, servidor, conta, relação, entitlement e aplica HTTPS+mTLS ao endpoint fixo do agente. Não mapear File Manager/SFTP nem inventar outra API. Sem config e agente mTLS operacionais, o plugin falha fechado.
- Entitlements: o manifesto declara o service key `log-viewer.logs`; o host ainda tem de associar o serviço a este plugin, aprovar a porta genérica `core.service_entitlements`, conceder `log-viewer:view` e `log-viewer:download` separadamente e configurar `history_days`, `max_lines`, `max_export_lines` e `refresh_seconds`. O plugin mantém limites absolutos de 500 linhas e 256 KiB.
- Auditoria MC-LOGS-02: cada leitura emite `log.read` com categoria `operations`, resultado `success`/`denied`/`unavailable` e apenas metadata `feature`, `resource_type`, `operation`, `count`, `bytes`. Não inclui linhas, IDs brutos, query, URL, cursor, headers ou exceções. Uma consulta só é devolvida depois de auditoria durável bem-sucedida.

## Estado funcional

Inclui páginas e endpoint JSON de leitura, descoberta de sites/fontes, paginação por cursor, filtros por severidade/código/pesquisa, normalização e sanitização server-side. O agente deve garantir que ficheiros mistos entre clientes não aparecem no Registry como fonte cliente-legível. Não é fornecido export/download até o entitlement e o teto `max_export_lines` existirem.

O recurso comum `hosting` só pode ser descoberto se o catálogo host aprovar `resource_read_types=("hosting",)`. Declarar o tipo no manifesto não concede scope. A configuração da associação `log-viewer.logs`, as permissões/grants do host e as portas internas de leitor/fontes são operações host-owned e não são autoativadas pelo plugin.

## Bloqueios antes de publicação

1. Aprovar no catálogo host-owned a distribuição, as port keys, scope `hosting`, associação `log-viewer.logs`, permissões/grants e limites.
2. Provisionar `log-viewer-host.json`, certificados/CA mTLS, agente e binding sintético autorizado no servidor de laboratório, sem expor os restantes logs.
3. Validar leitura remota e isolamento A/B com fontes sintéticas dedicadas ou `json_field` com tenant inequívoco; logs agregados sem marcador de tenant são recusados.
4. Validar lifecycle e correlação/auditoria HTTP no Core/Flask ativo. Os testes locais atuais não comprovam a composição HTTP.
5. Não instalar/publicar o plugin até leitura remota autorizada e isolamento estarem comprovados.

Os testes em `tests/test_log_viewer_plugin.py` são apenas mocks sintéticos e não provam comunicação remota, leitura real ou integração ativa no DEV.
