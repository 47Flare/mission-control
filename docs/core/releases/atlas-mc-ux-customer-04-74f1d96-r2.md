# Publicação Core DEV — MC-UX-CUSTOMER-04

- Release: `atlas-mc-ux-customer-04-74f1d96-r2`
- Release anterior: `atlas-core-stability-02-7646408`
- Base ativa clonada integralmente; overlay seletivo do commit Seth
  `74f1d96878033d7d5b66be3a6ecc1b2ebb674fcf` (`feature/mc-ux-customer-04`).
- Paths publicados:
  - `templates/core_audit_center.html` — SHA-256
    `e7cb77a2a85ed0474388244addaeaf0d1896548568beb0613dd678e71fd60217`.
  - `tests/test_audit_center.py` — SHA-256
    `1a136c686556d9b9f9a6c9e6a020bc655583cc08f63f55e1f3bcde0c87a5ed52`.
- SHA-256 do overlay: `e0fc9e0382892c2312387ce43540d223b6a8f9d124cd5fd6308cb8933f209314`.
- Backup consistente: `/opt/47flare-core-standalone/private-backups/core-atlas-mc-ux-customer-04-74f1d96-r2-20261128T051925Z`.
- Referência de rollback: `/opt/47flare-core-standalone/current-rollback-atlas-mc-ux-customer-04-74f1d96-r2`.
- Helper host-owned SHA-256: `5a8349e6e4d8902cf795c18a3a255ec5e6a751714541ff72dd62371e82c3c423`.
- Resultado observado: Core e worker ativos, Core/Gateway HTTPS 200, heartbeat recente,
  evento de auditoria `core_release_promoted` registado.
- Os oito plugins mantiveram versões e estado Desired=Applied=Ativo. O UUID da
  composição mudou como esperado após o restart; cada snapshot foi internamente coerente.
- Testes locais: `tests.test_core_release_deploy` 7/7 e Seth
  `tests.test_audit_center` 10/10 aprovados.
- A publicação não alterou a venv, a configuração de plugins, o Gateway nem as SQLite
  operacionais. Seth deve validar a apresentação desktop e mobile.
