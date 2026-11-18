# Atlas Core — Worker de tarefas de plugins

## Fonte da composição

O Core web e o worker oficial devem executar código da mesma release, através do caminho host-owned estável `/opt/47flare-core-standalone/current/app`. A unidade Core deve ter `Wants=47flare-core-plugin-worker.service` (snippet `deploy/47flare-core-standalone-worker-lifecycle.conf`), para voltar a puxar o worker sempre que o Core arranca. O worker declara `Requires=`, `After=` e `PartOf=47flare-core-standalone.service`: assim depende do Core e pára/reinicia com ele, mas uma falha do worker não derruba o Dashboard. A promoção atualiza `current` atomicamente e reinicia o Core; a dependência inicia o worker depois do Core. Não manter drop-ins com releases independentes.

Antes de carregar handlers, o worker compõe o catálogo aprovado e compara cada plugin com o estado desejado e aplicado do Core. As linhas aplicadas têm de cobrir a composição corrente, corresponder à revisão/estado desejados e partilhar um único `composition_id`. A verificação é repetida imediatamente antes de cada callback. Estados pendentes, divergentes ou incompletos falham fechadamente; o worker não marca plugins como ativos nem altera o estado aplicado.

O worker usa o mesmo catálogo privado, distribuições verificadas, portas host-approved e lifecycle da composição standalone. Não pode executar plugins fora do catálogo, nem operar diretamente sobre stores de plugins. Plugins devem declarar tarefas periódicas no manifesto e usar adapters/serviços injetados. Tarefas não devem depender de uma sessão de browser aberta.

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

Verificar que ambos `WorkingDirectory` resolvem para `current/app`, que a unidade Core inclui a dependência `Wants` do worker, que Desired/Applied dos plugins coincidem e que o heartbeat é recente antes de considerar uma tarefa operacional. Health HTTP do Core, sozinho, não demonstra saúde do worker.

O worker pode estar `enabled` mas `inactive` se tiver sido parado enquanto o Core continuava a servir. `PartOf=` propaga paragens/restarts do Core ao worker ativo, mas não cria por si só a dependência inversa de arranque. O drop-in acima corrige essa lacuna. Após o instalar, executar `systemctl daemon-reload` e reiniciar apenas `47flare-core-standalone.service`; verificar que ambos ficam `active/running` e que o heartbeat avança. Se a tarefa periódica puder gerar efeitos externos, confirmar antes os canais reais: o canal de email desligado não desativa notificações `in_app`.

## Domainer / Domain Watcher

O worker reconhece apenas tarefas declaradas por plugins aprovados e ativos. A verificação do Domain Watcher usa o scheduler persistente do host, com chave estável `domain-watcher:probe` e intervalo declarado pelo plugin. A inicialização pode criar/reconciliar apenas estado do scheduler; não criar monitores nem enviar notificações. Antes do primeiro probe contra monitores reais, coordenar com o responsável Domainer e confirmar que os monitores foram criados por interfaces/APIs autorizadas. Não escrever diretamente na SQLite do plugin para preparar testes.

## Rollback

Preservar release anterior e drop-ins antes da promoção. Para rollback, apontar atomicamente `current` para a release anterior, recarregar systemd se os drop-ins mudaram e reiniciar apenas web e worker standalone. Não restaurar backups SQLite sobre escritas posteriores; esta correção não requer migration de dados.
