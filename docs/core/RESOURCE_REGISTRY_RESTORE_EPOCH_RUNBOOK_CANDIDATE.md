# Resource Registry restore epoch — runbook candidato

**Estado:** procedimento candidato; revisão/aceitação pelo owner host e validação DEV ainda necessárias. Não foi aplicado no ambiente.

## Fonte de configuração

`CORE_REGISTRY_RESTORE_EPOCH` é uma configuração host-owned do processo worker. Deve permanecer estável entre restarts e upgrades normais, e fora da SQLite Resource Registry, da storage de plugins e do payload de backup coordenado dessas bases.

Para a unidade systemd oficial `47flare-core-plugin-worker.service`, a forma proposta é um drop-in root-owned em:

`/etc/systemd/system/47flare-core-plugin-worker.service.d/20-resource-registry-restore-epoch.conf`

Conteúdo:

```ini
[Service]
Environment=CORE_REGISTRY_RESTORE_EPOCH=<UUID-aleatório>
```

O valor é um identificador opaco, não um segredo. Deve ser idêntico para todas as execuções normais do mesmo estado Registry/plugin-storage. A composição recusa o feed se o valor estiver ausente ou malformado.

## Procedimento após restore

1. Manter o worker parado enquanto as bases são restauradas e verificadas.
2. Determinar se Registry e todas as storages privadas de plugins foram restauradas a um snapshot consistente. Se não for possível provar consistência, tratar como restore parcial.
3. Antes de reativar o worker após qualquer restore parcial, gerar um UUID novo e substituir o valor do drop-in. Não reutilizar o valor incluído em backup de sistema ou snapshot anterior.
4. Rever permissões root/0640 do drop-in; executar `systemctl daemon-reload`; confirmar o valor aplicado com `systemctl show 47flare-core-plugin-worker.service -p Environment` sem o copiar para logs ou relatórios públicos.
5. Iniciar o worker segundo o procedimento operacional já aprovado. A primeira poll de cada subscrição com a época nova tem de devolver `resync_required`; o consumidor persiste um snapshot Registry completo antes de concluir o token.
6. Validar a reconciliação e o estado Desired=Applied. Se a ressincronização falhar, manter o plugin/task suspenso e corrigir a causa antes de permitir entrega incremental.

Um rollback de código sem restore das bases não altera a época. Um rollback/restauro de dados que não garanta o mesmo ponto consistente exige UUID novo. Se o estado de Registry for anterior ao estado de plugin storage, ou vice-versa, não se permite retomar incrementalmente.

## Backups futuros

O plano de backup deve escolher e registar explicitamente uma destas opções:

- **Backup coordenado:** Registry e storages privadas são capturadas como conjunto consistente; a época correspondente é registada fora do payload e pode ser mantida no restore.
- **Backup independente/parcial:** qualquer restore roda a época antes de reativar o worker e força snapshot completo de cada subscrição.

Antes da publicação do feed, o owner host tem de identificar o armazenamento/gestão real deste drop-in no ambiente DEV, incluir o seu backup/rollback no procedimento oficial e validar o passo de rotação com um restore de laboratório. Este documento ainda não prova que o deployment ativo usa este drop-in.

