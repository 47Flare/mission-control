# Atlas Core — Worker de tarefas de plugins

## Fonte da composição

O Core web e o worker oficial devem executar código da mesma release, através do caminho host-owned estável `/opt/47flare-core-standalone/current/app`. A promoção de release atualiza o symlink `current` atomicamente e reinicia os serviços `47flare-core-standalone` e `47flare-core-plugin-worker` em conjunto. Não manter drop-ins com releases independentes.

Antes de carregar handlers, o worker compõe o catálogo aprovado e compara cada plugin com o estado desejado e aplicado do Core. As linhas aplicadas têm de cobrir a composição corrente, corresponder à revisão/estado desejados e partilhar um único `composition_id`. A verificação é repetida imediatamente antes de cada callback. Estados pendentes, divergentes ou incompletos falham fechadamente; o worker não marca plugins como ativos nem altera o estado aplicado.

O worker usa o mesmo catálogo privado, distribuições verificadas, portas host-approved e lifecycle da composição standalone. Não pode executar plugins fora do catálogo, nem operar diretamente sobre stores de plugins. Plugins devem declarar tarefas periódicas no manifesto e usar adapters/serviços injetados. Tarefas não devem depender de uma sessão de browser aberta.

O worker usa também `plugin-operations.lock`, separado de `plugin-scheduler.lock`.
Composição do Core/worker e batches de callbacks adquirem o lock de operações
em modo partilhado: ambos leem a mesma composição imutável e podem avançar em
paralelo. Alterações administrativas de estado e promoção de artefactos mantêm
modo exclusivo, que exclui tanto composições como callbacks. As composições
adquirem adicionalmente `plugin-composition.lock` em modo exclusivo, para que
duas inicializações (incluindo migrações transacionais de plugins) nunca corram
simultaneamente. A composição do worker que encontrar uma operação exclusiva
reaparece em ciclos de espera e não termina o serviço por causa de
`PluginOperationBusy`.

O lock não substitui o singleton do scheduler: `plugin-scheduler.lock`
continua a impedir dois workers. Os eventos JSON `plugin_operation_lock_*`
registam owner técnico validado, modo, PID, operation ID, espera, duração de posse e
resultado. A inspeção distingue lock ativo de metadados abandonados através da
prova do lock do kernel; a simples existência do ficheiro `.lock` não significa
que esteja ocupado. Metadados antigos só são removidos depois de uma aquisição
exclusiva provar que já não existe qualquer holder.

## Restart e diagnóstico

O systemd supervisiona o processo com `Restart=on-failure`, atraso entre tentativas e limite de arranques consecutivos. Isso evita ciclos rápidos quando uma release ou catálogo é inválido. Os detalhes técnicos ficam no journal privado; estados para UI devem usar códigos administrativos sanitizados. Ao falhar a composição, preservar Desired/Applied reais e corrigir primeiro release/configuração; não editar a SQLite para forçar ativação.

Comandos de diagnóstico no CT 47000:

```sh
systemctl show 47flare-core-standalone.service 47flare-core-plugin-worker.service \
  -p ActiveState -p SubState -p MainPID -p NRestarts -p WorkingDirectory -p ExecStart
systemctl cat 47flare-core-standalone.service 47flare-core-plugin-worker.service
journalctl -u 47flare-core-plugin-worker.service --since '-30 min' --no-pager
readlink -f /opt/47flare-core-standalone/current
```

Para identificar contenção, filtrar no journal por
`plugin_operation_lock_busy`, `plugin_operation_lock_acquired`,
`plugin_operation_lock_released`, `plugin_operation_lock_abandoned` e
`plugin_worker_startup_waiting_for_operation_lock`. Os campos `owner`,
`namespace`, `mode`, `operation_id`, `waited_ms`, `duration_ms` e `result`
permitem correlacionar a operação sem incluir payloads, credenciais ou dados
de clientes. A espera do worker é resumida no journal no máximo uma vez por
30 segundos, sem terminar o serviço.

Verificar que ambos `WorkingDirectory` resolvem para `current/app` e que Desired/Applied dos plugins coincidem antes de considerar uma tarefa operacional. Health HTTP do Core, sozinho, não demonstra saúde do worker.

## Domainer / Domain Watcher

O worker reconhece apenas tarefas declaradas por plugins aprovados e ativos. A verificação do Domain Watcher usa o scheduler persistente do host, com chave estável `domain-watcher:probe` e intervalo declarado pelo plugin. A inicialização pode criar/reconciliar apenas estado do scheduler; não criar monitores nem enviar notificações. Antes do primeiro probe contra monitores reais, coordenar com o responsável Domainer e confirmar que os monitores foram criados por interfaces/APIs autorizadas. Não escrever diretamente na SQLite do plugin para preparar testes.

## Rollback

Preservar release anterior e drop-ins antes da promoção. Para rollback, apontar atomicamente `current` para a release anterior, recarregar systemd se os drop-ins mudaram e reiniciar apenas web e worker standalone. Não restaurar backups SQLite sobre escritas posteriores; esta correção não requer migration de dados.
