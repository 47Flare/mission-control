# Release DEV — reconciliação do Plugin Manager

- Data: 2026-11-14
- Branch: `feature/atlas-plugin-manager-reconciliation`
- Commit do código publicado: `c39ea401cd6825decb7f15cff73d14da0a167a5f`
- Release CT 47000: `atlas-plugin-state-reconciliation-c39ea40`
- Serviço: `47flare-core-standalone.service`

## Diagnóstico

O Plugin Manager compara a composição carregada com uma linha aplicada partilhada na SQLite, usando um ID de composição process-local. Com mais de um processo, uma composição válida pode substituir o ID da outra e fazer com que o processo ainda a servir a aplicação indique `Applied=Unknown`. O reconciliador também não reparava uma linha aplicada ausente. A correção apenas volta a reconhecer um snapshot completo que a própria aplicação carregou, após validação dos estados em memória e compare-and-set da revisão Desired. Não infere ativação a partir do estado pretendido.

Na instância consultada, o HTML aberto antes do restart mostrava estado desatualizado. Após recarregar a página antes desta publicação, a SQLite e o Plugin Manager concordavam: Domain Watcher `Disabled/Disabled`; Ticker `Desired=Active/Applied=Disabled`. O Ticker já estava pendente e não foi alterado.

## Backup e rollback

Antes da publicação foram copiados por SQLite Online Backup API os sete ficheiros SQLite da instância, incluindo `standalone.sqlite3`, `plugin-state.sqlite`, `plugin-config.sqlite3`, `resource-registry.sqlite3`, `plugin-events.sqlite3`, `plugin-scheduler.sqlite3` e a base privada do Servers Manager. Todos passaram `PRAGMA integrity_check`. Os SHA-256 e o manifesto permanecem privados em:

`/opt/47flare-core-standalone/private-backups/20261114T111343Z-plugin-manager-c39ea40/`

Os 29 drop-ins anteriores também foram copiados para `systemd-drop-ins/` dentro desse backup. A release anterior permanece em `releases/atlas-ticker-host-allowlist-31b5a44/app`. O rollback consiste em remover o novo drop-in `...-zzzz-atlas.conf`, fazer `systemctl daemon-reload`, repor a release anterior como `WorkingDirectory` e reiniciar apenas o serviço standalone. Não foi aplicada migration.

## Validação observada

- 34 testes focados de composição, store, HTTP/CSRF e standalone: aprovados.
- Suite Core: 1.141 testes, 18 ignorados; uma falha em `test_navigation_is_consistent` (HTTP 503 para `/dashboard/domains`). O mesmo teste passou quando executado isoladamente; a interação entre suites continua por investigar.
- `https://core.47flare.com/core/health`: HTTP 200, com validação normal do certificado TLS.
- `/dashboard/admin/plugins`: carregou no Chrome autenticado e mostra estado atualizado após restart.
- Core2 Reference, Servers Manager e SFTP Manager: `Desired=Active/Applied=Active`.
- Ticker: permaneceu `Desired=Active/Applied=Disabled`, pendência preexistente.
- Domain Watcher 0.1.1: descoberta e compatibilidade confirmadas. A ativação autorizada foi tentada pelo Plugin Manager, mas o runtime reporta `Current=Error`, `Desired=Active`, `Applied=Disabled`, `Diagnostic=initialization_failed`. Não há composição ativa nem navegação disponível para o plugin.
- O serviço `47flare-core-plugin-worker.service` permaneceu parado para evitar executar a tarefa `probe` contra domínios reais. A declaração periódica do manifesto está presente, mas o worker não foi validado em execução.

O Core só expõe o código seguro `initialization_failed` no Plugin Manager e não registou o traceback da exceção de registo. A causa Python específica desta falha do plugin não ficou disponível sem instrumentação adicional; o código do plugin e o catálogo privado não foram alterados. A ativação do Domain Watcher permanece pendente de diagnóstico com o respetivo agente.
