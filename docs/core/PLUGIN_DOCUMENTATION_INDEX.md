# Core 2.0 — documentação para autores de plugins

Este índice é o ponto de entrada autónomo para desenvolver um plugin ou migrar um módulo BO. Não é necessário consultar o histórico de conversas ou adaptar a solução a um agente específico.

## Percurso recomendado

1. Ler [arquitetura Core](CORE2-ARCHITECTURE.md) e confirmar o estado implementado vs. laboratorial.
2. Consultar [contrato de plugins v1.0](PLUGIN_CONTRACT_V1.md) e [SDK mínimo](PLUGIN_SDK_V1.md).
3. Para código BO existente, seguir o [guia de migração](PLUGIN_MIGRATION_GUIDE_V1.md).
4. Rever [permissões e isolamento](PLUGIN_PERMISSIONS_ISOLATION_V1.md).
5. Rever [pacotes e serviços](PLUGIN_PACKAGES_SERVICES_V1.md).
6. Usar [instalação e remoção](PLUGIN_INSTALL_UNINSTALL_V1.md) e executar a checklist do SDK.

## Estado dos contratos

| Contrato/capacidade | Estado | Implementação / limite |
|---|---|---|
| Manifesto v1, SemVer e compatibilidade | Implementado | `core/contracts.py`, `core/plugin_registry.py`; aceita permissões vazias |
| Fontes aprovadas, allowlist e import lazy | Implementado | `core/plugin_sources.py`; host fornece explicitamente fontes confiáveis |
| Distribuição instalada verificada | Implementado | loader verifica metadados, entry point e RECORD; não autentica o publicador |
| Lifecycle `register` / `initialize` / `shutdown` | Implementado | `core/plugins.py`; sem hot-unload e sem efeitos irreversíveis em `register` |
| Autorização de rota e CSRF | Implementado | guard Core em cada pedido plugin; coberto em aplicações sintéticas |
| Navegação, menu, pesquisa e cartão | Implementado no shell modular | `add_menu_item`; só entradas ativas e autorizadas aparecem |
| Pacotes e serviços Core | Implementado na Fase B | versões, associações e validação; serviço não provisiona |
| Features/capabilities do manifesto para pacotes | Implementado na composição modular | plugins ativos fornecem metadata; standalone publicado não carrega plugins |
| Catálogo de serviço automático a partir do manifesto | Apenas especificado | criação e associação continuam explícitas no Core |
| Armazenamento isolado de plugin | Apenas especificado por adapter host | `plugin_ports` existe, mas não há StoragePort genérica |
| Email comum/templates para plugins | Apenas especificado | `email_integrations` é metadata; mailer de convites é privado ao host |
| Ações de IA | Apenas especificado | `ai_actions` é metadata; nenhum executor existe |
| Instalação/atualização/removal operacional | Não disponível | UI, journal e worker demonstrados apenas em laboratório |
| Plugin opcional na standalone publicada | Não disponível por desenho | `create_standalone_app` exige catálogo e allowlist vazios |

## SDK e plugin de referência

- API pública host/plugin: `core/contracts.py`, `core/plugins.py` e `core/plugin_registry.py`.
- Exemplo sem permissão própria: `sdk/examples/47flare_core2_reference_plugin/` — usa `core:authenticated` para a rota sintética de estado.
- Exemplo com permission própria + CSRF: `sdk/examples/47flare_example_plugin/` — `example:view` e `example:manage`.
- Exemplo instalado independentemente: `sdk/independent_demo/`.
- Builder offline: `sdk/build_example.ps1` e `sdk/requirements-build.txt`.
- Testes de distribuição e remoção: `sdk/tests/`.

Os exemplos são fixtures de desenvolvimento. Não os ativar na instância standalone operacional.
