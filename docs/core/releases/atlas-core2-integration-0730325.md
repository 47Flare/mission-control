# Atlas Core 2.0 — release de integração limitada

Data: 2026-11-13  
Branch: `feature/atlas-core2-integration`  
Commit: `073032567efb2a9e8b05beb3f034ef552430d7d9`  
Release ativa no CT 47000: `atlas-core2-integration-0730325`

## Âmbito

Esta candidata inclui somente a normalização de etiquetas PT/EN no Dashboard, a classificação dos assets modulares no relatório G47 e documentação da auditoria Core 2.0. Não inclui os módulos incompatíveis da branch local `feature/atlas-core2-consolidation`; não executa migrations e não altera autenticação, grants, configurações ou dados operacionais.

Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-plugin-settings-451db80/app`.  
Nova release: `/opt/47flare-core-standalone/releases/atlas-core2-integration-0730325/app`.  
Drop-in exclusivo: `/etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-core2-integration.conf`.

Artefacto TAR transferido: SHA-256 `9143e3cfd952a299d2a615e3d6d0f6e5739ad17f4d46f27feb5f6ec3be8e6710`.

## Backup privado

Backups consistentes produzidos através da API SQLite backup e mantidos fora do Git em:

`/opt/47flare-core-standalone/private-backups/20261113T155930Z-atlas-core2-integration-7b0c438/`

O diretório é root-only e os ficheiros estão em modo `0600`. Os três passaram `PRAGMA integrity_check=ok`.

| Ficheiro | SHA-256 |
|---|---|
| `standalone.sqlite3` | `93982b94cbb2a5c6649c203e0348c4e1eff6de5692702e1be7da709ffd8e4d48` |
| `plugin-state.sqlite` | `7cc5f7ac8bc2c5ac10e009c17f00201b0224b67a12a37aa5fad5993960122576` |
| `plugin-config.sqlite3` | `d5529e8ae3b058e1db38ac8df6f7f11393cce5e9891852e3547be209d202136c` |

Nenhuma base foi restaurada ou migrada. O hash não inclui credenciais em texto; os dados permanecem exclusivamente no CT.

## Validação

- `compileall` na release: aprovado.
- Suite completa antes da publicação, no mesmo código: 1.091 testes aprovados, 17 skips preexistentes.
- Após restart, systemd: `active/running`, release e `WorkingDirectory` corretos; listener Gunicorn em `192.168.1.100:18770`.
- HTTPS real com validação TLS: `/dashboard/login` 200; `/core/health` 200; `/dashboard/admin/plugins` e `/dashboard/admin/core` 401 sem sessão.
- O acesso autenticado foi validado pela suite sintética; não foi usada sessão real de Superadmin nesta publicação.
- Não foram aplicadas migrations Core 2.0. O schema administrativo permanece v6.

## Rollback

Retirar apenas o drop-in desta release e reiniciar o Core:

```sh
rm /etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-core2-integration.conf
systemctl daemon-reload
systemctl restart 47flare-core-standalone.service
```

O drop-in anterior volta a selecionar `atlas-plugin-settings-451db80`. Não restaurar SQLite: esta release não altera o esquema nem os dados.

## Limite da consolidação

Esta é uma correção segura sobre a referência funcional e uma candidata DEV, não a reconciliação dos 46 commits. Os módulos de settings multi-scope, Secret Store comum, permissões granulares, Event Store, mailer/outbox/templates e novos endpoints ainda precisam de port compatível, testes cruzados e análise de migration antes de publicação.
