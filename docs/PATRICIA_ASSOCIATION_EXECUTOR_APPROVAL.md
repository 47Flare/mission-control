# Candidata do executor — associações de recursos da Patrícia

Esta revisão parte do executor atualmente ativo, proveniente de
`feature/accounting-manager-010-preflight-approval` @
`412daa60d54a0479ae8077ee326eb3eff033ce92`. Preserva os controlos e as
aprovações existentes, incluindo Accounting Manager 0.1.10, o probe mTLS do
Gateway Host, `--health-only`, o predecessor e o rollback auditado.

Acrescenta somente allowances de instalação para estas wheels exatas:

| Plugin | Versão anterior → candidata | SHA-256 |
| --- | --- | --- |
| Servers Manager | 1.5.15 → 1.5.16 | `6f20297a3b5e2ebb2e0e4f8be7c5606055f4b8f91ab80b937442cccd671a75ab` |
| SQL Manager | 0.7.24 → 0.7.27 | `04b2d03e573b9828358d3a2cd7849c19b03e87c9d428cbf5af6a0f35cabf539b` |
| Domain Watcher | 0.2.6 → 0.2.8 | `6ad1e1b21aa3f7454f92974c9b213b704ba7768b41a6ad17b74d0387e75d56d7` |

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

## Verificações desta revisão

- `tests.test_patricia_association_wheel_approval`
- `tests.test_accounting_manager_010_notification_approval`
- `tests.test_gateway_preflight`
- `tests.test_sftp_manifest_contract_approval`

O conjunto acima valida as allowances candidatas e regressões que protegem as
aprovações Accounting, o health do Gateway e o contrato SFTP já existente.
