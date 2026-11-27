# Desenvolvimento e publicação de plugins no Mission Control DEV

**Estado em 27-11-2026:** o acesso SSH ao CT 47000 e o lock de composição/worker estão operacionais. O push GitHub e a instalação autónoma de wheels ainda não estão disponíveis nesta sessão. Este documento distingue comandos testados de operações que exigem desbloqueio; não autoriza contornar o Plugin Manager.

## Ambiente e identidade

- Repositório: `47Flare/mission-control`; worktrees em `C:\Users\Montas\Documents\47flare\worktrees`.
- DEV público: `https://mc.47flare.com`; Core no CT 47000.
- No Windows desta estação, o alias OpenSSH `47flare-node1` autentica a identidade `codex-audit`. A chave do host node1 foi confirmada pelo proprietário com fingerprint ED25519 `SHA256:756wEf35T1PWPAzVX9nEpHLewGmqGDJhFCOjb4f/j60`. O SSH deve usar `BatchMode=yes` e `StrictHostKeyChecking=yes`; uma chave diferente interrompe a operação.
- O acesso remoto autorizado usa `sudo -n /usr/local/sbin/codex-ct exec 47000 -- ...`. A execução deve permanecer limitada ao CT 47000. Não utilizar `node1.ps1`.
- Consultar `AGENTS.md`, os contratos em `docs/core/PLUGIN_AGENT_START_HERE.md` e o manifesto do plugin antes de modificar uma wheel.

## Comandos locais já exercitados

Na worktree do Core, em PowerShell:

```powershell
.\dev\plugin-dev.ps1 status
.\dev\plugin-dev.ps1 verify -Wheel C:\Users\Montas\Documents\47flare\worktrees\agents\ticker\devdata\wheelhouse\47flare_ticker_plugin-1.4.3-py3-none-any.whl -Sha256 cbf088d144efd10d894aac58f6a1c1a3f06122aee6ac8e98e494e5ea8500cb42
```

`status` apresenta a release Core efetiva, estado dos serviços Core/worker e código HTTPS do health. Resultado esperado: duas linhas `active` e `200`. `verify` compara o SHA-256 da wheel local com o valor previamente aprovado e apresenta `SHA256_OK`. Esta verificação não aprova a origem nem ativa o plugin.

Após commit numa branch de tarefa limpa, o comando implementado para publicação é:

```powershell
.\dev\plugin-dev.ps1 publish -Repository C:\Users\Montas\Documents\47flare\worktrees\mc-devops-01
```

O comando recusa `main`/`develop` e worktrees sujas, faz apenas push normal e compara o HEAD remoto com o local. **Nesta sessão o comando não pode completar:** `gh auth status` informa token inválido para a conta configurada, e os helpers Git falham com `NtCreateDirectoryObject ... 0xC0000022`. Reautorizar a identidade GitHub na estação de forma protegida e repetir o comando; não escrever token no repositório, URL ou chat. Uma branch local não publicada não é uma entrega GitHub.

## Composição e concorrência

O Core DEV executa a release `atlas-mc-devops-lock-e1213a4`. `plugin-operations.lock` é um `flock` de sistema operativo distinto de `plugin-scheduler.lock`. O Core usa-o durante a composição, o worker durante callbacks/dispatch e o Plugin Manager durante mudanças de estado. O executor laboratorial também o usa durante a promoção. O ficheiro operacional pertence a `flarecore`, tem modo `0600` e fica no diretório privado da instância. Um executor privilegiado abre o ficheiro existente; não o recria com outro dono.

O lock impede intervenientes cooperantes de alterar o estado partilhado ao mesmo tempo. Ele não instala uma wheel, nem transforma o executor G62 laboratorial num instalador standalone. Não lançar `pip install` diretamente no Core web/worker nem usar `plugin-scheduler.lock` como lock de implantação.

## Instalação e rollback

O mecanismo de instalação autónoma ainda não está publicado. As atualizações Ticker 1.4.3, Servers Manager 1.5.2 e Domain Watcher 0.2.5 foram concluídas pelo procedimento host-owned anterior, com verificação da wheel, backup SQLite consistente, wheel de rollback, paragem controlada Core/worker, recomposição e health. Este procedimento dependia de execução administrativa no CT 47000 e não é apresentado aqui como comando autónomo para Luna.

Até existir um executor standalone que aceite apenas artefactos previamente aprovados, com identidade de agente vinculada a um plugin, não utilizar o `pip` global ou editar `plugins.json` por iniciativa do plugin. O serviço web não deve executar uploads nem código arbitrário. Rollback exige o artefacto anterior preservado e uma nova composição confirmada; uma SQLite antiga só deve ser restaurada por necessidade de dados demonstrada.

## Diagnóstico objetivo

- `401 Unauthorized`: confirmar sessão Atlas e domínio `mc.47flare.com`; não concluir que a rota está ausente.
- `403 Forbidden`: confirmar grants, associação de serviço, conta e recurso selecionados; não acrescentar permissões globais.
- `404 Not Found`: confirmar versão realmente carregada, Desired/Applied e rota declarada.
- `integration_not_configured`: identificar a configuração host-owned em falta; não criar credenciais no plugin.
- SSH falha: verificar alias, identidade, `StrictHostKeyChecking` e fingerprint confiável. Não aceitar uma chave nova automaticamente.
- GitHub falha: executar `gh auth status` sem mostrar segredos; se a credencial estiver inválida ou o helper não arrancar, parar o push e preservar o commit local.
- Lock ocupado: esperar que a operação existente termine e revalidar versão/composição antes de repetir; não remover o ficheiro de lock.
- Wheel incompatível: comparar manifesto, Core API, entry point, dependências, port keys e hash aprovado antes de qualquer instalação.
- Composição pendente: consultar Desired/Applied/Current e logs do Core/worker; nunca escrever estados diretamente nas SQLite.

## Evidência operacional

No CT 47000, o lock foi testado entre processos e entre `flarecore` e um executor privilegiado. A release acima arrancou com Core/Gateway HTTPS 200, worker ativo e heartbeat `ok`; sete plugins tinham Desired=Applied=Ativo sob um único ID de composição. O backup anterior à publicação contém 13 SQLite operacionais em `/opt/47flare-core-standalone/backups/mc-devops-lock-20261127T-before`. O rollback de código aponta `current` para `atlas-mc-core-admin-01-b68047f` e reinicia apenas Core e worker.

O primeiro deploy autónomo de uma nova wheel e a execução da jornada por um Luna permanecem por validar. A prova requer credencial GitHub funcional e um executor standalone com aprovação/proveniência e autorização limitada ao plugin.
