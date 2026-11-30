# Publicação Core autónoma no DEV (MC-DEVOPS-CORE-01)

## Fluxo operacional existente

O Core DEV corre em `/opt/47flare-core-standalone/current`, que aponta para uma
release completa e imutável em `releases/`. A instância, as configurações dos
plugins e as bases SQLite permanecem em `instance/`, fora da release. Uma
publicação preserva a árvore ativa inteira e aplica somente ficheiros regulares
explicitamente escolhidos de um commit Git. Não instala código num processo em
execução, não substitui a venv e não escreve no estado do Plugin Manager.

O transporte e a execução continuam a usar a ligação existente, com host key
validada, e `codex-ct exec 47000`. Não são alteradas ACL, identidade SSH,
permissões globais ou unidades de outros CTs. O helper host-owned está limitado
ao standalone DEV do CT 47000. O lock existente
`/run/lock/47flare-plugin-deploy.lock` serializa promoções Core e de plugins; o
`instance/plugin-operations.lock` é adquirido sem espera para verificar e
proteger a janela da troca de release. Não se reutiliza o lock do scheduler.

## Comando de agente

Atualizar primeiro a referência remota pelo método Git já autorizado. Usar uma
worktree limpa e um commit normal publicado numa branch de tarefa. Para uma
integração seletiva, enumerar apenas os paths revistos e testados:

```powershell
.\dev\core-release.ps1 status
.\dev\core-release.ps1 publish `
  -Repository C:\Users\Montas\Documents\47flare\worktrees\<worktree> `
  -Branch feature/<branch> `
  -Commit <sha40> `
  -Release atlas-core-<tarefa>-<sha7> `
  -ExpectedCurrent <release-lida-no-status> `
  -Files templates\page.html tests\test_page.py `
  -Python <python-com-stdlib>
```

`status` expõe a release ativa, serviços, health HTTPS e composição. `publish`
exige que o commit exista e seja ancestral da referência local atualizada
`origin/<branch>`, valida que cada ficheiro selecionado é um blob regular e foi
alterado pelo commit, empacota apenas esses paths, calcula SHA-256 e verifica o
hash depois de SCP e da transferência para o CT. Se a origem do commit não
estiver no remote-tracking ref, o comando para; atualize o Git por um método
autorizado e repita. Não aceitar uma confirmação de origem apenas por nome de
versão.

## Preflight, promoção e rollback

O helper host-owned `/usr/local/sbin/47flare-core-release-promote.py`:

1. Confirma que `current` ainda aponta para `-ExpectedCurrent`, Core/worker e
   Core/Gateway HTTPS estão saudáveis, e que todos os plugins reportados pelo
   Plugin Manager têm Desired=Applied e pertencem a uma composição coerente.
   Plugins opcionalmente desativados são válidos quando ambos os estados são
   false. Refusa colisão de release, links simbólicos no overlay e operações
   concorrentes.
2. Faz uma cópia consistente de cada SQLite da instância com a Online Backup
   API. Cada cópia tem de passar `integrity_check` e `foreign_key_check`. O
   diretório privado é `0700`, os ficheiros são `0600`; hashes e metadados não
   contêm os dados da base.
3. Clona a release ativa completa, aplica somente o overlay selecionado e grava
   `RELEASE.json` e `deployment-manifest.json` com a proveniência. Configuração
   de instância e wheels não são alteradas.
4. Volta a verificar a release e composição, troca `current` atomicamente sob
   o lock existente e reinicia Core, worker e Gateway Host pela ordem gerida.
   Espera por Core/Gateway HTTPS 200, unidades Core/worker/Host/Proxy ativas,
   e heartbeat novo do worker. Compara novamente as oito entradas
   do Plugin Manager (plugin, versão, Desired e Applied) e exige que cada
   leitura corresponda a um único `composition_id`. O Core gera um UUID novo
   ao construir cada processo; esse runtime ID pode mudar legitimamente após
   o restart e não é usado como prova de mudança de plugins.
5. Regista `core_release_promoted` (ou resultado de rollback) no sink oficial
   Core que a Central de Logs e Auditoria já consulta, com categoria e metadados
   tipados, sem IDs, segredos ou texto livre.

Qualquer falha pós-troca repõe automaticamente `current` na release anterior e
reinicia Core, worker e Gateway Host. O helper não restaura SQLite no rollback de código. O
backup mantém-se para reconciliação caso haja uma necessidade de dados
específica.

Uma alteração ao promotor é instalada separadamente com `core-release.ps1 update-helper`, que cria backup versionado e exige o lock global. A promoção de
Core verifica que o SHA do promotor instalado corresponde ao helper da
worktree e recusa com `core_release_host_helper_mismatch_run_update_helper_first`
se forem diferentes; não substitui o executor como efeito colateral da release.

### Lifecycle do Application Gateway Host

O Gateway Host acompanha o Core: a unidade mantém `PartOf=` e `After=` para o
Core; o Core deve também incluí-la em `Wants=`. O drop-in versionado é
`deploy/standalone/47flare-core-application-gateway-host.conf` e deve ser
instalado como drop-in da unidade Core pelo procedimento host-owned, após
backup e `systemctl daemon-reload`. Assim, qualquer arranque/restart do Core
inclui o Host na mesma transação. O promotor e o executor de plugins continuam
a gerir explicitamente o Host e a verificar a unidade, separadamente do Proxy
e dos endpoints HTTPS.

O health operacional do Host é verificado diretamente pelo listener privado
mTLS em `10.50.0.100:18771`, usando a identidade já configurada do Proxy e a
CA do Host. A sondagem envia `{}` ao endpoint existente de autorização e exige
HTTP 400: esse resultado só ocorre depois da autenticação do cliente e da
execução da rota; a forma inválida não cria handoff, sessão ou autorização.
401, falha TLS/conectividade ou outro status falham fechadamente. O health
público do Proxy permanece uma verificação distinta. Promotor Core e executor
de plugins aplicam ambos estes checks. O comando oficial `plugin-dev.ps1 status`
também chama `47flare-plugin-deploy.py --health-only`, apresentando o resultado
privado separadamente do health público.

O instalador do promotor valida estaticamente as constantes e a estrutura do
candidato antes de substituir o helper instalado. Exige
`PROMOTER_CAPABILITIES` com `gateway-host-lifecycle-v1` e
`gateway-host-mtls-health-v1`, o Host em `SERVICES`, Host e Proxy em
`REQUIRED_HEALTH_SERVICES` e a chamada ao probe privado em
`_promotion_healthy`, além de `PROMOTER_INSTALL_GUARD_VERSION`. Um helper
antigo sem esse contrato é recusado; capacidades e versão do guard já
instaladas não podem regredir. A versão atual do guard é 2. A validação usa
AST e não executa o candidato.
O rollback de release Core continua a utilizar o mesmo conjunto explícito de
serviços.

Rollback manual, se necessário, usa o mesmo promotor:

```powershell
.\dev\core-release.ps1 rollback `
  -ExpectedCurrent <release-atual> `
  -Release <release-anterior>
```

O rollback também confirma locks, composição, heartbeat e health e reverte a
troca caso a validação falhe.

## Primeiro caso: MC-UX-CUSTOMER-04

O commit do Seth `74f1d96878033d7d5b66be3a6ecc1b2ebb674fcf` altera somente:

- `templates/core_audit_center.html`
- `tests/test_audit_center.py`

A candidata parte da release efetivamente ativa; não utiliza uma branch antiga
como substituição do Core. A composição do Plugin Manager e o conteúdo de
`plugins.json` e `application-gateway.json` são preservados. O Seth valida a
apresentação desktop/mobile depois da publicação.

## Fronteira e limitações

O helper serializa e valida operações cooperantes; não concede uma identidade
SSH por agente nem transforma o utilizador SSH atual num sandbox de plugins.
O acesso existente ao executor CT 47000 continua administrativo e dependente
da autorização da missão. Não altere ACL globais nem divulgue credenciais.
Um agente só deve selecionar paths necessários à sua alteração aprovada; o
artefacto e manifesto registam exatamente esses paths e respetivos hashes.

### Recuperação do worker por inconsistência de composição

O promotor aceita plugins opcionais desativados quando `Desired=Applied=false`;
continua a recusar qualquer divergência, composição mista ou plugin duplicado.
Para uma recuperação do worker existe o modo explícito
`-WorkerCompositionRecovery`, fixo ao commit de recuperação aprovado
`be17ca51b1701c0c7971ff6217559624278f1ca0` e limitado ao único overlay
`core/plugin_worker.py` (SHA-256 `180c52113569a78fbb6dfa0e0e6bd0d097a4df576b36c466a6dfe0a71150a8b2`).
Esse modo só aceita Core, Gateway Host e Proxy ativos, health público e probe
mTLS privados válidos, worker `failed` por `worker_composition_not_applied`,
confirmado no journal associado à `InvocationID` atual do serviço, e uma
composição coerente com pelo menos um plugin opcional desativado
(`Desired=Applied=false`) e outro ativo. O promotor serializa a operação pelos locks
existentes, faz backup consistente, aplica o overlay e reinicia os serviços na
ordem normal. A verificação pós-troca é a mesma da promoção normal: Core,
Gateway Host/Proxy, heartbeat novo do worker, composição Desired=Applied e
auditoria; qualquer falha repõe a release anterior. O modo não é um caminho
para alterações gerais enquanto o worker está inativo.

Exemplo, apenas após validar a causa do worker e confirmar os argumentos da
release:

```powershell
.\dev\core-release.ps1 publish `
  -Repository C:\Users\Montas\Documents\47Flare\worktrees\<core-branch> `
  -Branch <branch> -Commit <sha40> -Release <release> `
  -ExpectedCurrent <release-ativa> -Files core\plugin_worker.py `
  -WorkerCompositionRecovery -Python <python-com-stdlib>
```
