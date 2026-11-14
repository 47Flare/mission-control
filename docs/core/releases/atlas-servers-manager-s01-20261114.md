# Servers Manager S01 — instalação no Atlas DEV

Data: 2026-11-14 09:08 UTC (publicação do Core; validação funcional concluída após o reinício).

## Artefacto e código

- Plugin: branch `feature/servers-manager`, commit `0839ecb8d00c48cfa42fbc204a20a9c10b122527`, versão `1.0.0`.
- Wheel: `47flare_servers_manager_plugin-1.0.0-py3-none-any.whl`.
- SHA-256 validado no handoff e no destino: `be999fb180784d952295247650d28b2e637dd0dc049a65b9d80dbb0c960a7632`.
- Contrato genérico para chave de serviço declarada: commit Atlas `ef83e8b3add72f5e2dd65c67436f3a829aa4f112`.
- Correção genérica de autorização standalone: commit Atlas `26f265ded0dc260e547ea74d916844d8ba6f13f9`.
- Release ativa no CT 47000: `/opt/47flare-core-standalone/releases/atlas-admin-account-permission-scope-26f265d/app`.
- Release imediatamente anterior preservada: `/opt/47flare-core-standalone/releases/atlas-plugin-services-ef83e8b/app`.
- Branch de trabalho Atlas: `feature/atlas-plugin-worker-state`.

## Alterações de host

1. O catálogo privado aprovou a distribuição e apenas as capacidades `core.account_context` e `core.account_directory`.
2. O formulário de Serviços passou a permitir escolher uma chave de serviço declarada pelo manifesto e valida essa chave contra o manifesto ativo.
3. A autorização standalone aceitava apenas `admin:<capacidade>`, mas o provider de diretório usa `admin:accounts:view`. A validação foi alargada a segmentos hierárquicos `admin:...:...`; não foram concedidos grants de cliente.
4. O plugin usa por omissão `XDG_DATA_HOME`. Com `ProtectHome=yes`, a localização por omissão em `/home/flarecore` não era acessível. Os dois serviços Core/worker receberam `XDG_DATA_HOME=/opt/47flare-core-standalone/instance/plugin-data`; o sandbox não foi enfraquecido.
5. Os dados próprios do plugin ficam em `instance/plugin-data/47flare/servers-manager/inventory.sqlite3`.

## Backup e rollback

Backup consistente privado, criado antes da publicação:

`/opt/47flare-core-standalone/private-backups/20261114T090852Z-servers-manager-admin-authfix-26f265d/`

Foram usados os backups SQLite API/online para as sete bases da instância e `PRAGMA integrity_check` devolveu `ok` para todas. O hash SHA-256 do ficheiro privado `SHA256SUMS` é `0164733711843b59987b31e09700bdcfc2a3eaa705092f602f4a5c0b00cb113c`. Bases operacionais e manifesto de hashes permanecem fora do Git. O backup inclui cópias privadas dos drop-ins anteriores em `systemd/`.

Rollback: restaurar os ficheiros de drop-in de `systemd/` para os respetivos diretórios `47flare-core-standalone.service.d/` e `47flare-core-plugin-worker.service.d/`, executar `systemctl daemon-reload` e reiniciar apenas esses dois serviços. Os drop-ins de rollback apontam para `atlas-plugin-services-ef83e8b/app`; a release anterior e a wheel instalada permanecem preservadas. Validar `https://core.47flare.com/core/health` depois do rollback.

## Validação operacional

- Plugin Manager: `servers-manager` `Current/Desired/Applied: Active`, versão `1.0.0`.
- O catálogo e o formulário de associação mostram `servers-manager.inventory`.
- Foram criadas duas contas sintéticas DEV e associadas ao serviço; nenhuma conta real foi alterada.
- `https://core.47flare.com/servers-manager` e `/servers-manager/new` abriram com sessão Superadmin.
- Foi criado, editado e arquivado um registo sintético, associado às duas contas de teste. Nenhum servidor foi contactado. A SQLite do plugin conserva o registo arquivado.
- O Resource Registry recebeu dois recursos (um por conta); a edição avançou cada revisão para 3 e o arquivo deixou ambos `revoked`. O identificador e metadados do registo sintético não são copiados para este documento.
- Pedidos sem sessão para `/servers-manager` e `/servers-manager/new` devolveram HTTP 401.
- Após reiniciar Core e worker, ambos ficaram `active`; `/core/health` devolveu HTTP 200 `{"status":"ok"}`. `integrity_check=ok` em plugin-state, Resource Registry e SQLite do plugin; o estado ativo e o arquivo persistiram.
- Testes locais Atlas: 50 testes de Core 2.0, Resource Registry, distribuição de plugins, composição/lifecycle, scheduler, diretório e contexto de conta passaram. `git diff --check` passou.
- O bundle do plugin não foi alterado.

## Estado de outros plugins

`domain-watcher` ficou restaurado a `Desired/Applied Disabled`; não faz parte desta instalação. A última indicação diagnóstica `initialization_failed` persiste no estado do plugin desativado, sem rotas ou capacidades ativas.

## Funcional URL

Com sessão Superadmin: <https://core.47flare.com/servers-manager>.
