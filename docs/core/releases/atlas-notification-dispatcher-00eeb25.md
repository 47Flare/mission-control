# Atlas Notification Dispatcher — release DEV

- Release ativa: `atlas-notification-dispatcher-00eeb25`
- Código: commit `00eeb25857bcf3e7f2b14f6fad84ad0e7335b051` (`feature/atlas-notification-dispatcher`)
- Release anterior: `atlas-notification-dispatcher-8e7c12c`
- Artefacto: `atlas-notification-dispatcher-00eeb25.tar.gz`
- SHA-256 do artefacto: `01d3626ed6af0e0a5deb5f0e4ef187103f152bff9fcccc9e023db633d69b0f47`
- Instalação: `/opt/47flare-core-standalone/releases/atlas-notification-dispatcher-00eeb25`
- Atualizado: 2026-11-15 (UTC)

## Validação

- `47flare-core-standalone.service` e `47flare-core-plugin-worker.service`: `active/running`, `NRestarts=0` após promoção.
- `https://core.47flare.com/core/health`: HTTP 200, TLS verificado (`ssl_verify_result=0`).
- `/dashboard/admin/core/notifications` e `/dashboard/notifications/preferences` sem sessão: HTTP 401.
- Chrome autenticado: página administrativa aberta; worker `ok`, timestamp apresentado em UTC legível; email desligado; sem entregas registadas.
- Testes completos Core: 1175 aprovados, 18 ignorados. Testes focados após o último ajuste de apresentação/preferência: 27 aprovados.
- `compileall` e `pip check` passaram no artefacto da release.
- Não foram enviados emails, não foram criados monitores e não foram alterados plugins.

## Backups privados

Os backups permanecem no armazenamento privado do CT; bases operacionais, configuração e dados não são versionados. As cópias SQLite foram feitas online e cada cópia passou `integrity_check=ok`, com zero violações de foreign keys.

Backup pré-publicação inicial: `/opt/47flare-core-standalone/private-backups/atlas-notification-n01-20261115T070736Z`.

Backup pré-publicação da release final: `/opt/47flare-core-standalone/private-backups/atlas-notification-n01-20261115T071410Z`.

SHA-256 do arquivo de configuração do backup final: `a5c475be098a6e9c002ba4b70ffca60eef2bda36e7ca8394767b90e5371c29d3`.

SHA-256 do arquivo privado de configuração systemd/email do backup final: `03510b2d183cb15420fe6ed0cc2d2ae9f205be6cc210cc33e72203b79fa0a03c`. O arquivo contém configuração privada e não foi copiado para o Git.

SHA-256 das cópias SQLite do backup final:

| Base | SHA-256 |
|---|---|
| `plugin-config.sqlite3` | `0fd1d83df7dc3a28098c2d27a4227983290219ad7e1accd4db1539b3f7ad81a1` |
| `plugin-data/47flare/servers-manager/inventory.sqlite3` | `b1c77987b7906492f870dc1492882ddff74c18fbb8d7518b1ecc9981aa671f75` |
| `plugin-data/domain-watcher/plugin.sqlite3` | `c1d20289fdcd40117099638e3488cf7f54171aa92b4641bfbdb12be5ee5d543f` |
| `plugin-data/ticker/plugin.sqlite3` | `d26e36013a5c629bca3a37bba9ccf34bbc06c2b78f88bd707eb9ddd55b3ccc94` |
| `plugin-events.sqlite3` | `c637a7d8ee9d46ef855c39c6356912553608a071c1021414c5e232012a9be998` |
| `plugin-scheduler.sqlite3` | `12f52cf3f380efb83fcf907ec2b8a8e02e30fe3c48cde27b57b9394f76a73ac8` |
| `plugin-state.sqlite` | `fd87cbfca6291c53195aff527b3f4f2639e548c92cee20cf54529a4ec5d4c745` |
| `resource-registry.sqlite3` | `3e2bc28b26c8fb07a4819bd17076c180a7af9360df6e4bd035840496f1d80148` |
| `standalone.sqlite3` | `f45465d66e8940e4666c199d7230e200ccb879534575a38ee4b081608325b250` |

## Limitação de integração

O Domain Watcher 0.2.1 consultado nesta intervenção não declara `notification_events` e os payloads de worker não incluem `account_id`/`service_id`. O dispatcher genérico está operacional, mas não entrega notificações do Domain Watcher até o respetivo agente declarar uma política aprovada e emitir eventos com o contexto resolvido. Não foram alterados o plugin, os seus dados nem os monitores.

## Rollback

O rollback de código mantém os dados operacionais posteriores: criar uma ligação temporária `current-rollback` para `/opt/47flare-core-standalone/releases/atlas-notification-dispatcher-8e7c12c`, trocar atomicamente `/opt/47flare-core-standalone/current` para essa ligação e reiniciar apenas `47flare-core-standalone.service` e `47flare-core-plugin-worker.service`. Confirmar `/core/health` e o heartbeat. Não restaurar as bases de dados durante rollback de código; restaurar backup SQLite só se existir uma necessidade de dados concreta e após parar os processos que as utilizam.
