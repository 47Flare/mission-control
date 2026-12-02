# MC-DEVOPS-EXECUTOR-UPDATE-02

## Atualização auditável do executor de plugins

O helper de plugins é atualizado pelo comando oficial `plugin-dev.ps1 install-helper`, separado da promoção do Core. O comando só aceita uma worktree desta branch limpa cujo HEAD corresponda ao HEAD remoto; verifica que os blobs dos dois ficheiros do executor coincidem com o commit publicado. O helper remoto aceita apenas a transição de hash aprovada, ficheiro candidato com destino fixo dentro do staging e invocação do updater através do caminho fixo. Não aceita comandos nem destinos arbitrários.

O updater corre no CT 47000 como root através de `codex-ct`, exige o lock existente `/run/lock/47flare-plugin-deploy.lock` sem o criar nem remover, valida o hash predecessor/candidato, compila o Python, cria cópia privada do helper anterior e manifesto com branch/commit/hashes, e instala por `fsync` + `os.replace`. A operação e resultado são registados em `private-backups/plugin-executor-updates/operations.jsonl`. O resultado inclui `backup_id`; `plugin-dev.ps1 rollback-helper -BackupId <id>` só restaura o backup cujo manifesto, hash e estado atual correspondem à transição aprovada.

O ciclo do promotor Core é atualizado pelo `core-release.ps1 update-helper`; cria backup privado versionado com manifesto e chama o `install-helper` oficial sob o mesmo lock de deploy. Reversão usa `core-release.ps1 rollback-helper` com o `backup_id` e SHA anterior devolvidos na operação. Isto atualiza o helper operacional sem publicar uma árvore Core antiga.

## Wheels candidatas de associação

Esta branch atualiza o executor para reconhecer somente os artefactos exatos abaixo, com predecessores e deltas de manifesto aprovados: Servers Manager 1.5.16 (`6f20297a…`), SQL Manager 0.7.27 (`04b2d03e…`) e Domain Watcher 0.2.8 (`6ad1e1b2…`). O campo `assistant_actions` é contratual; mudanças fora dos campos e IDs de ação esperados falham fechadas. A permissão nova do Servers Manager limita-se a `servers-manager:inventory.associate`.

Esta exceção autoriza a instalação dessas wheels, não ativa catálogo nem política de ações. `assistant_action_catalog_enabled` e as allowlists/tipos de target continuam desligados até aprovação host-owned e alteração separada de `plugins.json`. A validação do executor confirma apenas a versão, hash e delta da wheel.

Após a atualização do executor, executar preflight apenas para as três wheels candidatas acima e, depois de cada instalação aprovada, confirmar o estado antes de avançar.

`plugin-dev.ps1 preflight` usa os mesmos argumentos de proveniência e wheel de `deploy`, mas termina no `--check-only` do executor. O artefacto não é instalado.

O segundo comando não instala a wheel. O executor repete o preflight do hash, proveniência, predecessor, catálogo/manifesto e saúde do Core/worker/Gateway antes de devolver `preflight_ok`. A instalação continua a ser uma operação separada, atribuída ao agente Backup Manager.

## Ciclo Core e Gateway

O promotor gere explicitamente Core, worker e Gateway Host. Pára em ordem inversa (Gateway Host, worker, Core) e inicia Core, worker e Gateway Host nessa ordem. O Gateway Proxy é uma dependência de health verificada antes/depois, mas não é reiniciado pela promoção Core. Promoção e rollback só terminam com Core e Gateway HTTPS 200, unidades geridas e Proxy ativos, composição dos oito plugins preservada e heartbeat recente do worker. Em falha, o link `current` regressa à release anterior e o caminho de recuperação reinicia e valida o conjunto.

## Testes

Os testes focados cobrem atomicidade/backup/auditoria/rollback do updater, hashes e proveniência incorretos, transição de manifesto/hash do Backup Manager, ordem e recuperação dos serviços e health do Core/Gateway com os quatro serviços, heartbeat recente e endpoints HTTP.

### Projeto Python em subdiretório

`plugin-dev.ps1 preflight` e `plugin-dev.ps1 deploy` aceitam `-ProjectSubdirectory` como caminho relativo ao checkout, por exemplo `-ProjectSubdirectory plugins/backup_manager`. O valor é validado sem caminhos absolutos, `..`, segmentos vazios, reparse points ou symlinks Git no caminho/projeto; o projeto resolvido e o seu `pyproject.toml` têm de permanecer dentro do checkout. O build reproduzido e a comparação de payload acontecem antes de qualquer transferência. O valor predefinido `.` mantém os projetos na raiz. Outros comandos recusam um subdiretório.

Teste de segurança: `pwsh -File tests/test_plugin_project_path.ps1`.
