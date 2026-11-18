# Atlas DEV — recuperação do Plugin Worker

## Causa

O worker tinha `UnitFileState=enabled`, mas estava `inactive/dead` desde 15-11-2026 18:10:59 UTC. O journal mostra um encerramento systemd limpo no mesmo segundo em que o Core standalone foi reiniciado; não há evidência de crash do worker. A unidade worker tem `Requires=`, `After=` e `PartOf=` apontados para o Core, mas a unidade Core não tinha `Wants=` do worker. Assim, um Core reiniciado com o worker já parado não o puxava de volta. O heartbeat persistido permanecia `ok`, mas datado de 15-11 e, portanto, não representava saúde atual.

## Alteração e recuperação

Foi adicionado ao host o drop-in `/etc/systemd/system/47flare-core-standalone.service.d/atlas-plugin-worker-lifecycle.conf` com `Wants=47flare-core-plugin-worker.service`. O mesmo snippet está versionado em `deploy/47flare-core-standalone-worker-lifecycle.conf`. Mantém-se a falha do worker isolada do Core: a dependência é `Wants`, enquanto `PartOf` continua a propagar o ciclo do Core para o worker.

Após `daemon-reload`, o worker foi iniciado e passou a executar a partir de `/opt/47flare-core-standalone/current/app`. Core e worker usam assim a release corrente; não foram alterados o SQL Manager, phpMyAdmin, outros plugins ou configurações Stalwart.

## Tarefas e canais confirmados

- Tarefa periódica persistida: `domain-watcher:probe`, intervalo 60 s, status `scheduled`, falhas 0 e sem `error_code` após as execuções observadas.
- O catálogo ativo também contém a declaração `domain-watcher:probe`; o worker voltou a reconciliá-la.
- Manifesto ativo do Domain Watcher declara notificações apenas `in_app`.
- `email_enabled=false`; a tabela de entregas não tinha filas; a outbox de eventos tinha três eventos históricos entregues. Não foram ativados canais email nem realizadas escritas no Stalwart. As três notificações Domain Watcher existentes são históricas (15-11); não foram criadas notificações novas durante esta validação.
- A única tarefa registada no scheduler operacional é `domain-watcher:probe`. O worker corre apenas tarefas efetivamente declaradas e aprovadas na composição carregada.

## Validação

- Worker: `active/running`, `NRestarts=0`, `WorkingDirectory=/opt/47flare-core-standalone/current/app`.
- Teste do caso de falha: parar apenas o worker e reiniciar o Core voltou a iniciá-lo automaticamente; serviço worker final `active/running`.
- Heartbeat Core: `ok`, atualizado em 2026-11-18 17:57:32 UTC.
- `domain-watcher:probe`: execuções periódicas depois dos dois restarts observadas no scheduler, `failures=0`, `error_code=NULL`; journal sem erros recorrentes após a recuperação. `systemd-analyze verify` não reportou erros; health HTTPS HTTP 200.
- Plugin Manager: os sete plugins mantêm Desired=Applied=1, mesma revisão e o mesmo `composition_id`.
- Health: `https://core.47flare.com/core/health` HTTP 200.

## Backup e rollback

Backup privado anterior à alteração das unidades:

- `/opt/47flare-core-standalone/private-backups/plugin-worker-lifecycle-before-20261118T1750Z/systemd-units-and-dropins.tar.gz`
- SHA-256: `e9eac15df127a1927e775452ef4a0f99546a4a0ce62f4d577cc111bc48fdce76`.

Rollback limitado: remover apenas o drop-in `atlas-plugin-worker-lifecycle.conf`, executar `systemctl daemon-reload` e reiniciar o Core se necessário. Isso restaura o comportamento anterior: um worker já parado pode não arrancar com um restart do Core. Para recuperar os ficheiros completos, usar o arquivo privado; não restaurar bases de dados.

## Git e release

Branch de trabalho: `fix/atlas-plugin-worker-lifecycle`. O código da aplicação não mudou; esta intervenção altera o wiring host-owned do systemd e documenta o snippet. A referência ativa de aplicação continua `atlas-plugin-applied-composition-4ae7985`.
