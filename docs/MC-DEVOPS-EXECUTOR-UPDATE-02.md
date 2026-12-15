# MC-DEVOPS-EXECUTOR-UPDATE-02

## Atualização auditável do executor de plugins

### Par de executor e helper aprovado — 15-12-2026

O executor ativo em `/usr/local/sbin/47flare-plugin-deploy.py` foi confirmado com SHA-256 `3110e3b2d053fbfd3ab998b88827654e735359180be1baa504a0ceee3f9f02bd`, correspondente ao blob de `dev/standalone_plugin_deploy.py` no commit `2146906d5db700406f29b33e93d59471906f991e` (branch publicada `integration/patricia-plugin-assistant-action-allowance-r2`). O executor não tem número semântico independente; o hash do blob e o commit publicado são a sua identidade canónica.

A revisão de artefactos avançou depois para o commit `721658fea06916928356ee9fdee7e28104b269f5` na mesma branch. O helper versionado nesse commit espera o executor atualizado com os três pins revistos; o candidato tem SHA-256 `9f581c667ab629b1e843428b28fe21663af9800b1eb6d2f0ffac61db231311a4`. A diferença entre o executor instalado (`3110…`) e o helper de desenvolvimento que esperava `4fd…`/`0b3…` surgiu porque a atualização de pins foi publicada no fluxo Patricia, mas não foi aplicada pelo fluxo host-owned correspondente. O branch de atualizador `feature/mc-devops-executor-update-02` publicado em `9207ad70d0aa05f65c764e1634e7e630aec950b5` ainda descrevia a transição antiga `4fd… → 0b3…`; esse candidato não contém as aprovações Patricia e não deve ser instalado sobre o executor atual.

O par operacional correto para esta transição é `3110… → 9f58…`. A versão `9f58…` parte do código de executor do commit `2146906` e só atualiza os hashes allowlisted dos artefactos Servers Manager (`561505…`), SQL Manager (`4d274d…`) e Domain Watcher (`dd2057…`), conforme o commit publicado `721658…`. Não altera pacotes instalados, catálogo, associações, permissões nem políticas. `dev/plugin_executor_update.py` fixa predecessor, candidato e branch de origem; `plugin-dev.ps1 install-helper` valida a worktree limpa e publicada, blobs do commit, hashes transferidos, lock global existente, backup privado e resultado instalado. O rollback oficial é `plugin-dev.ps1 rollback-helper -BackupId <id>`.

Para evitar recorrência, qualquer alteração do executor tem de atualizar em conjunto o seu blob aprovado, os pins predecessor/candidato do updater host-owned e as verificações de `plugin-dev.ps1`, acrescentar/atualizar testes e documentação, publicar a branch, e só então executar `install-helper`. Antes de `preflight`/`deploy`, confirmar que o hash do executor instalado é idêntico ao blob incluído no helper que será usado. Nunca resolver a divergência copiando ficheiros diretamente ao host, removendo a comparação de hashes ou instalando um candidato que retire aprovações existentes.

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

### Projeto Python em subdiretório

`plugin-dev.ps1 preflight` e `plugin-dev.ps1 deploy` aceitam `-ProjectSubdirectory` como caminho relativo ao checkout, por exemplo `-ProjectSubdirectory plugins/backup_manager`. O valor é validado sem caminhos absolutos, `..`, segmentos vazios, reparse points ou symlinks Git no caminho/projeto; o projeto resolvido e o seu `pyproject.toml` têm de permanecer dentro do checkout. O build reproduzido e a comparação de payload acontecem antes de qualquer transferência. O valor predefinido `.` mantém os projetos na raiz. Outros comandos recusam um subdiretório.

Teste de segurança: `pwsh -File tests/test_plugin_project_path.ps1`.

## Resultado operacional — 15-12-2026

- Commit publicado do updater: `10134f49dd4192195a7b06672068d34b69073d06` (`feature/mc-devops-executor-update-02`). O helper local e o executor host-owned foram alinhados pelo procedimento oficial: predecessor `3110e3b2d053fbfd3ab998b88827654e735359180be1baa504a0ceee3f9f02bd`, candidato instalado `9f581c667ab629b1e843428b28fe21663af9800b1eb6d2f0ffac61db231311a4`. O updater devolveu backup `plugin-deploy-executor-20261215T020139Z-3110e3b2d053`; não foi necessário reiniciar serviços porque o executor é carregado por invocação e não é um daemon.
- O alinhamento preserva o lock partilhado existente, valida a transição por hashes e commit publicado, e mantém backup privado e rollback pelo `plugin-dev.ps1 rollback-helper`. Nunca copiar o executor diretamente para o host.
- Domain Watcher `0.2.9` foi publicado pelo fluxo oficial a partir de `codex/domain-watcher-029-preserve-028`, commit `42c8b88856c6ed22cac8bf328bff48ed5ff93216`, wheel SHA-256 `a00f2876043835c334fff5bb6de605e56f568f89a1ca40146e089046b39dd4e1`. O preflight confirmou predecessor `0.2.8` e payload idêntico em 27 membros. Backup da instalação: `/opt/47flare-core-standalone/backups/plugin-domain-watcher-20261215T020412Z`.
- O readback posterior confirmou Core, worker, Gateway Host e Gateway Proxy ativos; health público e Gateway 200; composição `5ca121597d1a`, com os nove plugins Desired=Applied, incluindo Domain Watcher `0.2.9` e Maily `1.8.3`.
- A associação dos domínios ao Domain Watcher não ficou concluída. A tentativa autorizada de registar `47flare.com` como domínio da conta `47Flare` recebeu `domain_resource_unavailable` (503). A rota do plugin arquivou o registo criado quando a publicação Core Resource Registry falhou; a auditoria sanitizada regista `resource.publish` como falhada e não expõe o código da exceção. O estado atual mantém os quatro domínios e oito caixas associados ao Maily, sem os alterar; a ficha Core continua sem recursos `domain` do Domain Watcher para a conta. Não repetir a operação nem criar monitorizações até identificar a falha interna do Registry por um canal diagnóstico aprovado.
- Não foram alterados os pacotes/planos da conta, associações Maily, caixas de correio, DNS, sites ou alojamentos nesta operação.
