# Atlas — contratos administrativos genéricos para plugins

## Release DEV

- Branch: `feature/atlas-admin-plugin-contracts`.
- Commit: `2870073a3f25fae014fc7d754d827e277352d06a`.
- Release ativa no CT 47000: `/opt/47flare-core-standalone/releases/atlas-admin-plugin-contracts-2870073/app`.
- Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-core2-admin-csp-7fba531/app`.
- Artefacto do Core transferido: `/tmp/atlas-plugin-admin-contracts-2870073.tar`; SHA-256 `6c5508be3442ddb5306cbf481b75744a6b55afa2bfc5703a136de0440a226a87` (hash local e CT coincidentes).
- Drop-in dedicado: `/etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-admin-plugin-contracts.conf`.
- Serviço: `47flare-core-standalone.service`, utilizador `flarecore`, Gunicorn em `192.168.1.100:18770`.
- Sem migration e sem alteração ao catálogo privado nesta publicação.

## Backup privado e rollback

Backup criado antes de ativar o drop-in em `/opt/47flare-core-standalone/backups/atlas-admin-plugin-contracts-20261113T191537Z/`.

As bases `standalone.sqlite3`, `plugin-state.sqlite`, `resource-registry.sqlite3` e `plugin-config.sqlite3` foram copiadas com SQLite `Connection.backup()`. Todas passaram `PRAGMA integrity_check=ok`; os SHA-256 são, respetivamente:

- `standalone.sqlite3.backup`: `b98a823f57a4ac66067451924bfa35af3c446a6f5bdca7b447d3b1944118920b`.
- `plugin-state.sqlite.backup`: `fefc9ceedc5cac71cf22006a2e02d0a79683c7f3ba5b3c2cec21aca4e8e28d14`.
- `resource-registry.sqlite3.backup`: `6f2b25bf3db34f1aac5f4b82ec9f8cad67a73db57f6e80b21b4739b0406c77a5`.
- `plugin-config.sqlite3.backup`: `d5529e8ae3b058e1db38ac8df6f7f11393cce5e9891852e3547be209d202136c`.
- `plugins.json`: `28b78030b934db5757c44e170d74feada7ee48faa24efd6697bd6b83f905c672`.
- `systemd-dropins.tar.gz`: `753ba99f43a339708cef8e2c0954d56a31d354ebb4f966a11b08a331c214849c`.

Os backups permanecem em armazenamento privado, modo `0600`, fora do Git. Para rollback, remover apenas o drop-in desta release, recarregar systemd e reiniciar o Core:

```sh
rm /etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-admin-plugin-contracts.conf
systemctl daemon-reload
systemctl restart 47flare-core-standalone.service
```

O drop-in anterior seleciona a release `atlas-core2-admin-csp-7fba531`. Não restaurar as bases: esta release não as migra nem escreve nelas.

## Contratos disponibilizados

- `context.resources.resolve_service_id(service_key, permission=..., context=...)` aceita apenas uma chave declarada no manifesto, revalida identidade/contexto/permissão e devolve o ID concreto da associação ativa do próprio plugin ou `None`. `own_services(...)` e `register(account_id, service_id, ...)` mantêm compatibilidade.
- `core.account_directory` é uma capability host-approved com `for_plugin(plugin_id).list_active()`, autorizada por chamada para Superadmin e `admin:accounts:view`; devolve só `{id, name}` de contas ativas. Continua a exigir `core.account_context` para operar numa conta.
- `navigation[].roles` aceita `client` e/ou `superadmin`. Sem o campo, mantém-se o comportamento anterior. A navegação é filtrada e o Core devolve 403 para o endpoint registado com papel incompatível; as políticas de rota e autorização backend continuam obrigatórias.
- A allowlist permanece controlada pelo host. Plugins só recebem capacidades incluídas em `PluginSource.port_keys`/catálogo privado.

## Servers Manager S01 — preparação, não instalação

O manifesto e o README foram lidos na branch GitHub [`feature/servers-manager`](https://github.com/47Flare/mission-control/tree/feature/servers-manager), commit `17072ec`. O catálogo privado operacional contém atualmente apenas `core2-reference`; o Servers Manager não está instalado nem ativado. O código do plugin não foi alterado e o catálogo não foi modificado.

Foi construída, sem dependências de rede, a wheel `47flare_servers_manager_plugin-1.0.0-py3-none-any.whl` a partir do commit S01. SHA-256: `dbac765e02b0f19aa5c9ada521ad13c0861e0df114b647e40914bec29482f0f7`. Artefacto local: `worktrees/atlas-admin-plugin-contracts/devdata/servers-manager-wheel/`.

Depois da aprovação do artefacto pelo fluxo oficial de instalação do host, a entrada de catálogo deverá usar estes valores (em JSON `plugins.json`):

```json
{
  "name": "servers-manager",
  "distribution_name": "47flare-servers-manager-plugin",
  "entry_point_name": "servers-manager",
  "entry_point_value": "servers_manager:create_plugin",
  "module_name": "servers_manager",
  "manifest_path": "servers_manager/manifest.json",
  "port_keys": ["core.account_context", "core.account_directory"],
  "initialize_on_startup": true
}
```

O Plugin Manager runtime só administra plugins presentes no catálogo e instalados; não instala wheels por si. A instalação/ativação do S01 fica separada desta publicação Atlas. Após aprovação e instalação oficial, confirmar o SHA-256 da wheel, adicionar a entrada privada e ativar o plugin pelo Plugin Manager. Não copiar a configuração privada para o Git.

## Validação

- 47 testes focados passaram depois da integração na base `c39e54e`: conta Superadmin e negação a clientes, allowlist/injeção da capability, resolução de associação, parser do manifesto, proteção de endpoint por papel, lifecycle e composição standalone.
- Suite geral na branch: 1117 testes, 18 skipped, 1 falha (`test_panel.Tests.test_navigation_is_consistent`, `GET /dashboard/domains` devolve 503). A base `c39e54e`, sem esta alteração, falhou 4 testes em 1101; a falha restante corresponde à inconsistência de navegação preexistente e não foi introduzida por estes contratos.
- Depois da publicação/reinício: unidade ativa, PID principal novo, WorkingDirectory aponta para esta release e listener TCP está em `192.168.1.100:18770`.
- HTTPS real: `/dashboard/login` `200`, `/core/health` `200`, `/dashboard/admin/plugins` sem sessão `401`.
- A validação de autorização específica foi feita com identidade e contas sintéticas; nenhuma conta real foi alterada. Não foi feita instalação do S01.
