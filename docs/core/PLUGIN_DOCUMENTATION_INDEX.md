# Core 2.0 — documentação para autores de plugins

Este índice é o ponto de entrada autónomo para desenvolver um plugin ou migrar um módulo BO. Não é necessário consultar o histórico de conversas ou adaptar a solução a um agente específico.

## Percurso recomendado

1. Ler [arquitetura Core](CORE2-ARCHITECTURE.md) e confirmar o estado implementado vs. laboratorial.
2. Consultar o [fluxo ponta a ponta de integração](PLUGIN_INTEGRATION_FLOW.md), o [contrato de plugins v1.0](PLUGIN_CONTRACT_V1.md) e o [SDK mínimo](PLUGIN_SDK_V1.md).
3. Para código BO existente, seguir o [guia de migração](PLUGIN_MIGRATION_GUIDE_V1.md).
4. Rever [permissões e isolamento](PLUGIN_PERMISSIONS_ISOLATION_V1.md).
5. Rever [pacotes e serviços](PLUGIN_PACKAGES_SERVICES_V1.md).
6. Declarar configurações tipadas em [configuração de plugins](PLUGIN_CONFIGURATION_V1.md) e recursos partilhados em [Resource Registry](PLUGIN_RESOURCE_DISCOVERY.md).
7. Usar [instalação e remoção](PLUGIN_INSTALL_UNINSTALL_V1.md) e executar a checklist do SDK.

## Estado dos contratos

| Contrato/capacidade | Estado | Implementação / limite |
|---|---|---|
| Manifesto v1, SemVer e compatibilidade | Implementado | `core/contracts.py`, `core/plugin_registry.py`; aceita permissões vazias |
| Fontes aprovadas, allowlist e import lazy | Implementado | `core/plugin_sources.py`; host fornece explicitamente fontes confiáveis |
| Distribuição instalada verificada | Implementado | loader verifica metadados, entry point e RECORD; não autentica o publicador |
| Lifecycle `register` / `initialize` / `shutdown` | Implementado | `core/plugins.py`; sem hot-unload e sem efeitos irreversíveis em `register` |
| Eventos de auditoria/log de plugins | Implementado e publicado no DEV (`atlas-mc-logs-02-a4c7ea7`) | `context.services.audit` é fonte-bound pelo Core; eventos e metadados allowlisted no sink existente, consulta Superadmin e retenção separada. Ver `PLUGIN_AUDIT_LOG_CONTRACT_V1.md`. A integração é opcional e não exige alteração aos oito plugins instalados. |
| Autorização de rota e CSRF | Implementado | guard Core em cada pedido plugin; coberto em aplicações sintéticas |
| Navegação, menu, pesquisa e cartão | Implementado no shell modular | `add_menu_item`; só entradas ativas e autorizadas aparecem |
| Configurações tipadas por plugin | Implementado no standalone | `configuration_schema`, formulário Core com CSRF/autorização, SQLite privada, segredos cifrados e vista namespaced só para o plugin ativo |
| Resource Registry / descoberta entre plugins | Implementado e publicado no standalone DEV (`atlas-resource-registry-798cde5`) | Store privado, manifesto opcional e vista provider-scoped; scopes de consumo continuam decisão do host. Validado com testes sintéticos; sem plugin especializado integrado nem API REST |
| Worker Resource Reader por tarefa | Candidate em `feature/ssl-core-integration`; revisão Atlas pendente | `core.worker_resource_reader` deriva contas por associação/entitlement, prende ao callback e composição e revalida reads; auditoria HMAC obrigatória. Ver `WORKER_RESOURCE_READER_V1.md`; catálogo DEV não aprovado |
| Resource Change Feed para lifecycle | Candidate v2, fora da branch ativa | Feed durável transacional com retenção, cursor, resync e restore epoch. Ver `RESOURCE_CHANGE_FEED_V2_PROPOSAL.md`; não é event bus nem requisito M2.5 |
| Restore epoch do Resource Registry | Runbook candidato, host approval pendente | `CORE_REGISTRY_RESTORE_EPOCH` obriga novo snapshot após restore parcial; procedimento systemd candidato em `RESOURCE_REGISTRY_RESTORE_EPOCH_RUNBOOK_CANDIDATE.md`; não aplicado no DEV |
| DNS snapshot por Registry Domain | Candidate em `atlas/ssl-active-integration`; aprovação de catálogo pendente | `core.domain_dns_snapshot` aceita `domain_ref`, deriva nome no Core, qualifica DNSSEC e mantém proxy `indeterminate`. Ver `DOMAIN_DNS_SNAPSHOT_V1.md` |
| Leituras do Resource Registry em contexto Superadmin por conta | Implementado nesta branch; publicação DEV pendente | `discover`, `get`, `related` e `discover_services` aceitam o contexto devolvido por `core.account_context`; revalidação por pedido, scope host-owned e auditoria. Ver `PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md` |
| Pacotes e serviços Core | Implementado na Fase B | versões, associações e validação; serviço não provisiona |
| Features/capabilities do manifesto para pacotes | Implementado na composição modular e agora carregável no standalone | a descoberta só aceita distribuição e spec aprovados pelo host |
| Catálogo de serviço automático a partir do manifesto | Apenas especificado; não bloqueia a referência | criação e associação continuam explícitas no Core |
| Armazenamento isolado de plugin | Publicado no standalone DEV `atlas-core-maily-service-catalog-4bf5107` | `core.plugin_storage` dá ao plugin aprovado um SQLite privado. O plugin gere schema/migrations e isolamento tenant. Ver `PLUGIN_HOST_CAPABILITIES_V1.md` |
| Resolução do contexto Superadmin e serviço do plugin | Publicado no standalone DEV `atlas-core-maily-service-catalog-4bf5107` | `core.account_context` resolve apenas contas ativas após autorização Core; `context.resources.own_services(...)` devolve associações ativas do próprio provider |
| Email comum/templates para plugins | Apenas especificado | `email_integrations` e `email_templates` são metadata; mailer de convites é privado ao host; bloqueia integração de email comum, não plugins sem email |
| Eventos comuns | Apenas especificado | `events` é reconhecido como metadata; não existe event bus genérico |
| Ações de IA / assistentes | Parcial/experimental | `ai_actions` v1 continua metadata; `assistant_actions` tipado, aprovação host e broker sintético em `PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md`; API REST, confirmação persistente, idempotência e handoff da pesquisa ainda não existem |
| Instalação/atualização/remoção | Parcial, exercitada no standalone DEV | operação de package é host-side; Plugin Manager gere ativação persistente, não instalação web |
| Plugin opcional no standalone DEV | Exercitado com `core2-reference` | allowlist privada de `PluginDistributionSpec`; relatório `releases/atlas-reference-plugin-standalone.md` |

## SDK e plugin de referência

- Auditoria e decisões de reconciliação Core 2.0: [`CORE2-INTEGRATION-AUDIT.md`](CORE2-INTEGRATION-AUDIT.md).
- API pública host/plugin: `core/contracts.py`, `core/plugins.py` e `core/plugin_registry.py`.
- Exemplo sem permissão própria: `sdk/examples/47flare_core2_reference_plugin/` — usa `core:authenticated` para a rota sintética de estado.
- Exemplo com permission própria + CSRF: `sdk/examples/47flare_example_plugin/` — `example:view` e `example:manage`.
- Exemplo instalado independentemente: `sdk/independent_demo/`.
- Builder offline: `sdk/build_example.ps1` e `sdk/requirements-build.txt`.
- Testes de distribuição e remoção: `sdk/tests/`.

O exemplo Core2 foi instalado, ativado e removido no standalone DEV; a referência exata desta prova consta em `docs/core/releases/atlas-reference-plugin-standalone.md`.

