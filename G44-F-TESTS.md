# G44-F — testes e validação

Ambiente local com `FLAREBO_LAB=1`, `TEMP/TMP` apontados para `devdata` e fixtures artificiais. Nenhum serviço externo, conta real, credencial ou Google foi contactado.

## Passaram

- Lote funcional: **93 testes**, abrangendo bootstrap legacy e modular, sessões e CSRF, OAuth sintético, autorização, membership, revogação, transferências/delegações, isolamento, rotas legacy e adapters Core.
- Lote Core/isolamento: **119 testes**, abrangendo ativação staged/falha do Plugin Manager, módulos opcionais, suporte/tickets, permissões, revogação, transferências, isolamento, bootstrap legacy/modular e adapter Authlib injetado.

Comandos completos: `python -m unittest tests.test_core_host_adapters tests.test_core_identity_oauth tests.test_core_session_and_lab_audit tests.test_modular_dashboard_lab tests.test_legacy_dashboard_composition tests.test_client_permissions tests.test_mail_authorization_revocation tests.test_review_isolation tests.test_panel`; e `python -m unittest tests.test_core_plugins tests.test_core_plugin_catalog tests.test_optional_module_absence tests.test_tickets tests.test_client_permissions tests.test_mail_authorization_revocation tests.test_cross_module_transfer tests.test_review_isolation tests.test_legacy_dashboard_composition tests.test_modular_dashboard_lab tests.test_core_host_adapters`.

Houve uma execução preliminar sem `TEMP/TMP` de laboratório, que falhou ao inicializar a fixture SQLite, e uma seleção incorreta (`tests.test_support`, módulo inexistente). Ambos foram corrigidos; os dois lotes finais acima passaram.

## Limites

- Não foi executado todo o conjunto da suite.
- OAuth Google operacional não foi acionado; o adapter foi exercitado apenas com provider fake e claims sintéticos.
- Autorização e armazenamento de auditoria mantêm-se nos módulos/esquemas existentes; não houve alteração operacional.
