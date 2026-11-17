# SDK mínimo de plugins Core

O SDK mínimo é composto pelo contrato tipado do host, o manifesto JSON v1, exemplos independentes, um builder de wheel offline e harnesses de conformidade. Não existe um segundo pacote de identidade/autorização para instalar dentro do plugin.

Para persistência plugin-owned, contexto Superadmin e lookup do próprio serviço, consultar [capacidades host genéricas](../docs/core/PLUGIN_HOST_CAPABILITIES_V1.md). A implementação está na branch Atlas `feature/atlas-generic-plugin-host-capabilities` e aguarda integração; não presumir que já existe no standalone DEV `b4f8953`.

## Referências

- [Contrato v1.0](../docs/core/PLUGIN_CONTRACT_V1.md)
- [Estado implementado vs. especificado](../docs/core/PLUGIN_DOCUMENTATION_INDEX.md)
- [Guia de migração BO → Core](../docs/core/PLUGIN_MIGRATION_GUIDE_V1.md)
- [Permissões e isolamento](../docs/core/PLUGIN_PERMISSIONS_ISOLATION_V1.md)
- [Pacotes e serviços](../docs/core/PLUGIN_PACKAGES_SERVICES_V1.md)
- [Instalação/desinstalação](../docs/core/PLUGIN_INSTALL_UNINSTALL_V1.md)

## Exemplos

| Caminho | Demonstra |
|---|---|
| `examples/47flare_core2_reference_plugin/` | Manifesto completo, feature, serviço vazio, navigation PT/EN, lifecycle e rota protegida por `core:authenticated`, sem permission própria |
| `examples/47flare_example_plugin/` | Distribution/entry point, permissions próprias, GET/POST com políticas distintas e CSRF do Core |
| `independent_demo/` | Package independente construído e ensaiado sem importar o código do Core |

## APIs de runtime

As interfaces normativas de host estão em `core/contracts.py`: `Identity`, `ClientContext`, `HostingContext`, `AuthorizationRequest`, `AuthorizationDecision`, `CoreServices`, `CoreConfig` e `PluginManifest`. O plugin implementa `create_plugin()` e os métodos `register(context)`, `initialize(context)` e `shutdown(context)`.

O package de plugin não tem de importar módulos internos do Core. O host fornece `PluginContext` durante a composição e protege rotas. Para execução independente, importe apenas Flask e dependências explicitamente aprovadas; mantenha o manifesto/entry point alinhados com o host.

## Testar e construir

Leia primeiro `docs/core/PLUGIN_SDK_V1.md`. O builder `build_example.ps1` usa `--no-index`, lock de build e diretório externo para o artefacto. A wheel de exemplo não deve ser commitada. O host ainda exige aprovação explícita da distribuição e do `PluginDistributionSpec`. A prova do exemplo Core2 sem permissões próprias está em `sdk/tests/test_core2_reference_plugin.py`.

O SDK tem harnesses sintéticos. O primeiro exercício operacional no standalone consta em `docs/core/releases/atlas-reference-plugin-standalone.md`; a aprovação do host continua necessária e a wheel nunca se ativa automaticamente.
