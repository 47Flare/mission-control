# Atlas Gateway Signon Contract — extensão DEV 1.1.0

Data: 2026-11-18  
Branch: `feature/atlas-gateway-signon-contract`  
Commit da release: `60c6a1073d833ff84b931bf03d87485671b762dc`  
Base de desenvolvimento ativa: `feature/atlas-application-gateway-dev` em `c8af7b3`  
Release ativa CT 47000: `atlas-gateway-signon-60c6a10`  
Release anterior preservada: `atlas-application-gateway-v1-91cb40b`  
Arquivo standalone SHA-256: `752cb7f8f01978939ef36e2351b7a7e6c4c8cb4e531d365e68189eb5c1276008`

## Âmbito publicado

A extensão Application Gateway Authorization 1.1.0 acrescenta o `service_id` concreto resolvido à autorização, recibos de broker one-use por mTLS, revalidação do contexto no resgate, encaminhamento de claims apenas por headers internos, isolamento dos cookies da aplicação por sessão Gateway e uma outbox privada para retries de revogação síncrona.

O commit de referência `376131d` está noutra branch e não foi copiado nem mesclado cegamente. A release foi construída sobre a linha DEV que já servia o Gateway v1 e continha atualizações Core posteriores; foi preservado o caminho operacional corrente e mantidos os contratos base compatíveis.

A política operacional permanece no target/upstream sintético existente. A allowlist privada atual não contém brokers nem target SQL. Não foram alterados Caddy, DNS, firewall, certificados, vhost, SQL Manager, phpMyAdmin, MariaDB, outros plugins ou CTs. A release não declara a integração phpMyAdmin concluída.

## Backup privado

Diretório no CT 47000, modo `0700`, proprietário `flarecore`:

`/opt/47flare-core-standalone/private-backups/atlas-gateway-signon-20261118T170000Z/`

As cópias foram feitas pela SQLite Online Backup API antes de mudar o symlink; cada cópia passou `integrity_check=ok` e `foreign_key_check` com zero violações. Os ficheiros permanecem privados no CT.

| Cópia privada | SHA-256 |
|---|---|
| `application-gateway.sqlite3.backup` | `77762e92b854bad779377f52a8a3de71b8da90e6af8eff011f71dc3d8955d8dd` |
| `standalone.sqlite3.backup` | `c2f9c530669aee1ebc0ed76c714a6185bdbe6899c21694d7e34dfc719be2a721` |
| `plugin-state.sqlite.backup` | `7465f46eff5b71d3081624c44dc2f75795f561a4a278f65aa81e5299a2e9bfe6` |
| `resource-registry.sqlite3.backup` | `c290e5610d54159576308e6dd103e30b55aefa6583bd771a13f08a15062eca79` |
| `application-gateway.json` (cópia privada, inalterada) | `0ac2954cd98233f550d8d1e9d64eb27c9d4cc88f816fe16b2a9ee77415d09280` |

Release anterior preservada em `/opt/47flare-core-standalone/releases/atlas-application-gateway-v1-91cb40b`. O link de rollback é `/opt/47flare-core-standalone/current-rollback-atlas-gateway-signon-60c6a10`.

## Validação observada

- Arquivo transferido para o CT: SHA-256 igual ao artefacto local; `compileall` da árvore Core na venv oficial passou antes da ativação.
- Após a troca atómica de `current`, Core, host API, proxy, upstream sintético e firewall ficaram `active`.
- `/core/health` via HTTPS: HTTP 200.
- `/application-gateway/demo/health` via HTTPS e vhost existente: HTTP 200.
- `/application-gateway/demo/` sem handoff: HTTP 401; não foi encaminhado como sessão autenticada.
- Probe mTLS real Gateway→Core com certificado existente no CT (pedido inválido e vazio): HTTP 400 `request_invalid`, confirmando TLS/identidade e endpoint sem criar autorização.
- Listeners: Core `192.168.1.100:18770`; host mTLS `10.50.0.100:18771`; proxy `10.50.0.100:18773`; upstream sintético `127.0.0.1:18774`.
- Testes locais: 47 passaram nos módulos de Gateway, proxy runtime e regressão de composição/identidade/jornada standalone; 15 testes específicos do contrato Gateway também passaram. `compileall` e `git diff --check` passaram.

O teste de integração local cobre handoff one-use, mTLS, sessão expirada, replay, permissão e recurso revogados, isolamento A/B, recibos, cookies/CSRF da aplicação, falhas Core/upstream e outbox de revogação. Não foram feitas operações SQL reais nem validação do SignonScript.

## Rollback

O rollback de código é atómico e mantém os dados posteriores:

```sh
ln -s /opt/47flare-core-standalone/releases/atlas-application-gateway-v1-91cb40b /opt/47flare-core-standalone/current-rollback-next
mv -Tf /opt/47flare-core-standalone/current-rollback-next /opt/47flare-core-standalone/current
systemctl restart 47flare-core-standalone.service
systemctl restart 47flare-application-gateway-proxy.service
```

Depois, confirmar `/core/health`, `/application-gateway/demo/health` e que a rota protegida sem handoff continua a devolver 401. A alteração de schema é aditiva: manter `application-gateway.sqlite3` e não restaurar cópias de backup sobre atividade posterior.

## Pendências SQL Manager

O Atlas entrega a política host-owned, o handoff, o resgate de recibo mTLS e o callback idempotente de revogação. O agente SQL Manager tem de implementar o broker/lease, o `SignonScript`, credenciais MariaDB temporárias por base e o endpoint de revogação/encerramento de ligações. Antes de aprovar target real, Atlas deve ligar o adapter de revogação ao lifecycle operacional, instalar a configuração mTLS privada do broker e validar o upstream phpMyAdmin isolado apenas no CT 47003. A autorização Gateway usa `service_key=sql-manager.sql`, `permission=sql-manager:view`, `resource_type=database`; `view` não concede privilégios DDL.
