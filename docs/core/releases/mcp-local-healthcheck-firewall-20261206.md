# Correção do healthcheck MCP e firewall G63 — 2026-12-06

## Causa

Após a atualização Debian 12.15, o MCP respondia normalmente em `192.168.1.100:18771`, mas o `ExecStartPost` validava o endpoint local no mesmo endereço. A tabela `inet g63_core_standalone` aplicava o `drop` de TCP/18771 a qualquer destino local, incluindo o tráfego recebido pela interface `lo`. A exceção temporária inserida na tabela ativa resolveu o probe, mas não estava no ficheiro persistente e desapareceria após uma reaplicação ou arranque da firewall.

O healthcheck pode levar 69,5 segundos no pior caso: vinte probes de até 3 segundos e dezanove intervalos de 0,5 segundo. `TimeoutStartSec=45s` podia terminar a unidade antes do seu limite próprio. O código do healthcheck não foi relaxado e a semântica OAuth não foi alterada.

## Alterações

- A fonte persistente inclui uma única exceção: `iifname lo`, origem e destino `192.168.1.100`, TCP/18771. Ela precede a regra externa de allow/drop.
- Uma reaplicação substitui somente `inet g63_core_standalone` num único batch nftables. Não executa `flush ruleset` e preserva a tabela `inet atlas_application_gateway`.
- O serviço da firewall usa o mesmo helper fixo no arranque e em `ExecReload`; não elimina a tabela em `ExecStop` nem antes da substituição.
- O unit MCP ordena o arranque depois do unit da firewall e requer/binda-se a ele. O unit continua depois do Core. A relação `PartOf` propaga uma operação explícita de restart da firewall; a publicação desta correção usa apenas reload e não reinicia MCP ou Core.
- `TimeoutStartSec=90s` fornece 20,5 segundos acima dos 69,5 segundos teóricos do probe.

## Publicação host-owned

O promoter recebe uma ação fixa `install-firewall-profile --profile mcp-loopback-18771-v1`. O host aceita apenas cinco nomes e hashes compilados no promoter, em staging privado fixo, e serializa instalação com `/run/lock/47flare-plugin-deploy.lock`. Não aceita caminhos, comandos, URLs ou regras nftables do chamador. Antes de escrever cria backup `root:root`, modo 0700, com conteúdo, ownership, grupo e modo originais dos ficheiros. Substitui cada ficheiro atomicamente, valida hashes e permissões, executa `systemctl daemon-reload` e faz `systemctl reload 47flare-core-standalone-firewall.service`.

O promoter verifica as regras ativas e compara os MainPID de Core e MCP antes e depois. Nenhum `restart`, `stop`, reinício do CT ou reload de `nftables.service` é usado. Se a instalação falhar, repõe os ficheiros a partir do backup e faz apenas `daemon-reload`, mantendo intacta a tabela temporária que já sustentava o MCP. Se essa recuperação ou a verificação de disponibilidade falhar, devolve `recovery_required` e preserva o backup.

Sequência a partir de uma worktree limpa e publicada:

```powershell
& .\dev\core-release.ps1 -Action update-helper -Repository <worktree> -Branch codex/mcp-firewall-loopback-01 -Commit <commit>
& .\dev\core-release.ps1 -Action publish-firewall -Repository <worktree> -Branch codex/mcp-firewall-loopback-01 -Commit <commit>
& .\dev\plugin-dev.ps1 status
```

`update-helper` preserva o promoter anterior em backup privado antes de o substituir. `publish-firewall` exige que o HEAD remoto corresponda exatamente ao commit, valida os hashes e permissões de origem, verifica o helper instalado e usa staging fixo no CT. Guardar o `backup_id` impresso pelo promoter. Não fazer `systemctl restart` durante esta publicação.

Se o comando responder `firewall_profile_failed_recovered`, os ficheiros anteriores foram restaurados, a tabela em memória continuou a ser validada e os PID foram preservados; o update persistente não foi aplicado. Investigar a falha e repetir somente após confirmar o estado. Se responder `recovery_required:<backup_id>:...`, parar novas operações e preservar o backup indicado para recuperação administrativa.

## Validação

O workflow `MCP firewall regression (Debian 12)` verifica o batch nftables numa imagem Debian 12 isolada e sem rede, repete a aplicação, confirma ausência de duplicados, preserva uma tabela sentinel, verifica o unit com `systemd-analyze` e executa os testes Python do perfil, healthcheck e transação do promoter. O workflow não acede ao CT nem publica alterações.

Depois da publicação, confirmar: Core/worker/Gateway permanecem no estado esperado; MCP continua `active`; os MainPID de Core/MCP não mudaram; o probe devolve o 401 com metadata OAuth esperada; a regra aparece uma vez; sharedhost continua aceite; os drops externos permanecem. A persistência após reboot é coberta pelo caminho `ExecStart` (ficheiro base quando a tabela não existe); não se reinicia o CT nesta validação.
