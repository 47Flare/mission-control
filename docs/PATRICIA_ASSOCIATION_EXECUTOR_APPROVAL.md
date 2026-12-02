# Candidata do executor — associações de recursos da Patrícia

Esta revisão parte do executor atualmente ativo, proveniente de
`feature/accounting-manager-010-preflight-approval` @
`412daa60d54a0479ae8077ee326eb3eff033ce92`. Preserva os controlos e as
aprovações existentes, incluindo Accounting Manager 0.1.10, o probe mTLS do
Gateway Host, `--health-only`, o predecessor e o rollback auditado.

Acrescenta somente allowances de instalação para estas wheels exatas:

| Plugin | Versão anterior → candidata | Commit fonte | SHA-256 da wheel |
| --- | --- | --- | --- |
| Servers Manager | 1.5.15 → 1.5.16 | `6a9a398fb90de8b069b56c9703f6bd63c090f0a4` | `561505ea879f18efd9e86d7cc86b21bb7563ca89d83157304fc4c147e3da20c4` |
| SQL Manager | 0.7.24 → 0.7.27 | `8d0af6616f51740b0f12dd5534e29253e6e922c3` | `4d274d0617d7a07724954262ba16a951b5829bbddc0bccc6a2ae15c9cd1e8d86` |
| Domain Watcher | 0.2.6 → 0.2.8 | `121c907977f011c7a23e4267608b0396aedc41a9` | `dd20572657daa6cc95c9db0ad25fa9c2cc9ba609a1a60a9503fd7eac8e776674` |

A verificação exige o delta exato de manifest, os IDs/versões/capabilities,
serviços, resource types, `critical`, `mcp:admin`, confirmação obrigatória e a
permissão adicional única do Servers Manager. Não ativa o catálogo MCP, uma
allowlist, target policy ou confirmação no host. Essas configurações Core
continuam a ser uma etapa separada.

A transição agora está fixada para o helper ativo
`7c365b41008b8b57213f692cffb33fdb860c78e3655aaafb8b5b39ed945a1da6` →
`3110e3b2d053fbfd3ab998b88827654e735359180be1baa504a0ceee3f9f02bd`, usando
`plugin_executor_update.py` 1.2.0 e esta branch como proveniência. O comando
oficial continua a exigir o backup privado auditado e suporta rollback para o
helper atual; a autorização para o executar depende da revisão deste diff final.

Os artefactos candidatos têm payload e metadados byte-idênticos às wheels
reconstruídas dos commits de origem; os SHA-256 acima fixam os ZIPs candidatos
exatos (os ZIPs reconstruídos têm timestamps diferentes).

## Verificações desta revisão

- `tests.test_patricia_association_wheel_approval`
- `tests.test_accounting_manager_010_notification_approval`
- `tests.test_gateway_preflight`
- `tests.test_sftp_manifest_contract_approval`

O conjunto acima valida as allowances candidatas e regressões que protegem as
aprovações Accounting, o health do Gateway e o contrato SFTP já existente.
