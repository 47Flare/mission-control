# Core 2.0 — fundação (Fase A)

Esta entrega acrescenta uma base aditiva ao SQLite standalone existente. A arquitetura, o contrato e os procedimentos operacionais estão documentados em `CORE2-FOUNDATION.md`.

## Modelo e contrato

- Catálogo de pacotes com versões imutáveis, atribuição a contas e entitlements.
- Serviços Core registados como ligados ou por provisionar, sem provisionamento externo.
- Grants individuais e overrides auditados; `deny` prevalece, `allow` não cria grants e os entitlements limitam permissões em contas que já usam pacotes.
- Grants de plugin armazenados separadamente; desativar/desinstalar revoga e reinstalar exige nova atribuição.
- Contrato do Plugin Registry para identidade, versão, compatibilidade, features, permissões opcionais, serviços, navegação, configuração, email e ações declarativas futuras.
- Plugin de referência sem permissões próprias e plugin exemplo com endpoint(s) protegidos por permissões próprias.

O Plugin Registry apenas projeta `PluginSource` fornecidas pelo host e pelo loader verificado existente. Não descobre código por varrimento nem executa upload.

## Migração e segurança

O esquema Core Admin passa de versão 3 até 5 através de DDL aditivo dentro da transação SQLite já usada pela inicialização. Não são criados pacotes nem associações sintéticas nos dados operacionais. Nenhuma base operacional ou informação pessoal foi incluída no Git.

## Testes

```text
python -m unittest tests.test_core2_domain_foundation tests.test_core_plugin_registry_contract tests.test_core_administration tests.test_core_plugins tests.test_core_plugin_lifecycle tests.test_plugin_artifact_executor tests.test_g61_plugin_state_composition tests.test_g61_plugin_command_center_e2e tests.test_standalone_identity_evolution tests.test_standalone_client_journey
Ran 104 focused tests — OK
```

`compileall` e `git diff --check` passaram. A descoberta completa executou 1062 testes: 17 ignorados e uma falha G47 de paridade já conhecida para `/dashboard/brand.svg` e `/dashboard/superadmin-autofill-guard.js` (`not_verified`), fora desta alteração.

## Fora desta Fase A

Os formulários administrativos para editar pacotes/serviços/grants não foram adicionados ao Dashboard nesta fase. OpenAPI, settings/email globais e criação unificada de cliente permanecem fases posteriores. O lifecycle instalado continua a ser controlado pelo host e por nova composição; não há hot-unload.
