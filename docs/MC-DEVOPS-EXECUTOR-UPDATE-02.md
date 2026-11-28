# MC-DEVOPS-EXECUTOR-UPDATE-02

## Atualização auditável do executor de plugins

O helper de plugins é atualizado pelo comando oficial `plugin-dev.ps1 install-helper`, separado da promoção do Core. O comando só aceita uma worktree desta branch limpa cujo HEAD corresponda ao HEAD remoto; verifica que os blobs dos dois ficheiros do executor coincidem com o commit publicado. O helper remoto aceita apenas a transição de hash aprovada, ficheiro candidato com destino fixo dentro do staging e invocação do updater através do caminho fixo. Não aceita comandos nem destinos arbitrários.

O updater corre no CT 47000 como root através de `codex-ct`, exige o lock existente `/run/lock/47flare-plugin-deploy.lock` sem o criar nem remover, valida o hash predecessor/candidato, compila o Python, cria cópia privada do helper anterior e manifesto com branch/commit/hashes, e instala por `fsync` + `os.replace`. A operação e resultado são registados em `private-backups/plugin-executor-updates/operations.jsonl`. O resultado inclui `backup_id`; `plugin-dev.ps1 rollback-helper -BackupId <id>` só restaura o backup cujo manifesto, hash e estado atual correspondem à transição aprovada.

O ciclo do promotor Core é atualizado pelo `core-release.ps1 update-helper`; cria backup privado versionado com manifesto e chama o `install-helper` oficial sob o mesmo lock de deploy. Reversão usa `core-release.ps1 rollback-helper` com o `backup_id` e SHA anterior devolvidos na operação. Isto atualiza o helper operacional sem publicar uma árvore Core antiga.

Após a atualização do executor, executar apenas o preflight do Backup Manager 1.3.3:

`plugin-dev.ps1 preflight` usa os mesmos argumentos de proveniência e wheel de `deploy`, mas termina no `--check-only` do executor. O artefacto não é instalado.

O segundo comando não instala a wheel. O executor repete o preflight do hash, proveniência, predecessor, catálogo/manifesto e saúde do Core/worker/Gateway antes de devolver `preflight_ok`. A instalação continua a ser uma operação separada, atribuída ao agente Backup Manager.

## Ciclo Core e Gateway

O promotor gere explicitamente Core, worker e Gateway Host. Pára em ordem inversa (Gateway Host, worker, Core) e inicia Core, worker e Gateway Host nessa ordem. O Gateway Proxy é uma dependência de health verificada antes/depois, mas não é reiniciado pela promoção Core. Promoção e rollback só terminam com Core e Gateway HTTPS 200, unidades geridas e Proxy ativos, composição dos oito plugins preservada e heartbeat recente do worker. Em falha, o link `current` regressa à release anterior e o caminho de recuperação reinicia e valida o conjunto.

## Testes

Os testes focados cobrem atomicidade/backup/auditoria/rollback do updater, hashes e proveniência incorretos, transição de manifesto/hash do Backup Manager, ordem e recuperação dos serviços e health do Core/Gateway com os quatro serviços, heartbeat recente e endpoints HTTP.
