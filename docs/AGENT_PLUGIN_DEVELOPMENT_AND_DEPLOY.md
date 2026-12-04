# Desenvolvimento e publicação de plugins no Mission Control DEV

**Estado em 27-11-2026:** SSH, push GitHub, lock de composição/worker e comando host-owned de instalação/rollback estão operacionais no CT 47000. A validação visual autenticada continua dependente de uma sessão autorizada. Este documento distingue os resultados efetivos dos ensaios locais.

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

O comando recusa `main`/`develop` e worktrees sujas, faz apenas push normal e compara o HEAD remoto com o local. Nesta sessão, o sandbox de execução devolveu `NtCreateDirectoryObject ... 0xC0000022` e apresentou a credencial GitHub como inválida; **a mesma identidade já autorizada no keyring funcionou quando a execução foi aprovada fora desse sandbox**. Em sessões Codex com a mesma restrição, solicitar a elevação da execução do comando oficial através de `exec_command` com `sandbox_permissions: require_escalated`; não criar outro helper nem copiar tokens. O primeiro push normal criou `feature/mc-devops-01` em `50e0f1f58bbc0325d72edc9506a9445b80455efd`; uma segunda execução do comando oficial devolveu `Everything up-to-date` e confirmou o mesmo HEAD remoto. Uma branch local não publicada não é uma entrega GitHub.

## Composição e concorrência

O Core DEV executa a release `atlas-mc-devops-lock-e1213a4`. `plugin-operations.lock` é um `flock` de sistema operativo distinto de `plugin-scheduler.lock`. O Core usa-o durante a composição, o worker durante callbacks/dispatch e o Plugin Manager durante mudanças de estado. O executor laboratorial também o usa durante a promoção. O ficheiro operacional pertence a `flarecore`, tem modo `0600` e fica no diretório privado da instância. Um executor privilegiado abre o ficheiro existente; não o recria com outro dono.

O lock impede intervenientes cooperantes de alterar o estado partilhado ao mesmo tempo. Ele não instala uma wheel, nem transforma o executor G62 laboratorial num instalador standalone. Não lançar `pip install` diretamente no Core web/worker nem usar `plugin-scheduler.lock` como lock de implantação.

## Instalação e rollback

Para a tranche de associação, a proveniência é reportada em níveis distintos:

1. **Payload revisto:** os ficheiros do pacote numa wheel local correspondem,
   byte a byte, aos blobs do commit aprovado. Isto não prova o conteúdo instalado
   no host.
2. **Payload instalado:** o verificador read-only compara os hashes/tamanhos do
   `RECORD` instalado e o digest dos ficheiros do pacote com o payload revisto.
   O digest exclui `RECORD` e os ficheiros pip-gerados `INSTALLER`, `REQUESTED`
   e `direct_url.json`.
   O verificador também confirma ownership root e ausência de escrita group/world
   desde cada ficheiro até à raiz do filesystem, incluindo os pais da venv.
   Isto prova equivalência do payload, não a wheel ZIP exata nem o isolamento da
   compilação.
3. **Wheel exata instalada:** exige um recibo contemporâneo, host-owned, que
   associe o SHA-256 do arquivo à instalação. `direct_url.json` é metadata pip
   mutável; o verificador apresenta o seu hash apenas como declaração registada,
   não como recibo ou atestação assinada. Wheels ZIP diferentes podem conter os
   mesmos ficheiros de pacote.

O comando `verify-installed` está a ser preparado para Servers Manager, SQL
Manager e Domain Watcher. A operação compara apenas metadata da distribuição e
ficheiros instalados no ambiente, sem ler dados de clientes, copiar artefactos,
alterar runtime, planear policies ou ativar ações. A equivalência de payload,
por si só, não aprova a ativação MCP. Até DevOps fornecer o verificador
host-owned e confirmar a proveniência do payload instalado, `policy-plan`,
aceitação do preflight de plugins e aplicação de policies mantêm-se suspensos.

O âmbito do verificador é deliberadamente limitado às raízes fixadas do pacote
e de `.dist-info`: não valida todos os ficheiros da virtualenv nem a equivalência
dos bytes gerados para `console_scripts` (confirma a presença do wrapper e o seu
hash conforme o `RECORD`). A instalação temporária das três wheels foi exercitada
localmente em Windows com `--no-compile`; falta repetir numa virtualenv Linux
temporária, incluindo ownership/modes e o wrapper em `venv/bin`. Até essa prova,
este resultado não valida a instalação Linux completa nem permite integrar ou
atualizar o helper no host.

`dev/plugin-dev.ps1 deploy` verifica o SHA-256 local, o commit fonte publicado no branch indicado e a igualdade de conteúdo da wheel reconstruída numa árvore limpa. Depois confirma a versão predecessor, a allowlist host-owned e o manifesto, transfere a wheel por SSH com verificação de hash no node1 e no CT, e invoca `/usr/local/sbin/47flare-plugin-deploy.py` **exclusivamente no CT 47000**. A execução é offline e não corre no processo web. O executor serializa deployments, cria backups consistentes das SQLite, instala numa cópia da venv, troca a venv com Core/worker parados, confirma health e restaura a venv anterior automaticamente em falha. Não modifica `plugins.json`, permissões ou configuração de outros serviços.

Exemplo real, na worktree Core, executado com elevação aprovada para o helper GitHub quando necessário:

```powershell
.\dev\plugin-dev.ps1 deploy -Plugin maily -Version 1.7.0 -Predecessor 1.6.9 -Wheel C:\Users\Montas\Documents\47flare\worktrees\agents\maily-plugin\devdata\maily-1.7.0-wheelhouse\47flare_maily_plugin-1.7.0-py3-none-any.whl -Sha256 71797c752c4e9253c474642d7cf23928e2663f6e03216cec78e6e45d547ea2ba -SourceRepository C:\Users\Montas\Documents\47flare\worktrees\agents\maily-plugin -SourceBranch feature/maily-client-admin-ux -SourceCommit 3f23900ebbd8cfee9bfc8d4a35f7af95bc1788e7
.\dev\plugin-dev.ps1 status
```

O instalador exige uma wheel já aprovada pela missão, com digest completo; o commit fonte tem de estar publicado e ser ancestral do HEAD remoto do branch indicado (permitindo rollback). O payload reconstruído deve ser idêntico; carimbos ZIP e os ficheiros gerados `RECORD`/`WHEEL` são ignorados nessa comparação. O catálogo host-owned delimita identidade, entry point, manifesto e capacidades. O executor recusa mudanças nas permissões, serviços, Resource Registry, configuração, Core API ou dependências declaradas relativamente à distribuição instalada; essas alterações exigem aprovação host-owned por processo separado. Um predecessor diferente bloqueia o deploy antes de parar os serviços. Os sete plugins permanecem carregados por composição normal; a presença da wheel na venv, por si só, não prova aplicação.

Para rollback, usar o mesmo comando com `-Version` anterior, `-Predecessor` atual, wheel anterior preservada e a proveniência publicada dessa wheel; ou restaurar a `venv-previous` indicada pelo registo de deploy se o executor tiver feito rollback automático. Não restaurar uma SQLite antiga sobre escritas posteriores sem reconciliar. O rollback Maily 1.7.0 → 1.6.9 → 1.7.0 foi executado no DEV com recomposição confirmada. O primeiro ensaio do helper falhou antes da paragem porque um prefixo SHA no nome da wheel é rejeitado pelo pip; o helper foi corrigido para conservar o basename original e o ciclo completo passou.

## Diagnóstico objetivo

- `401 Unauthorized`: confirmar sessão Atlas e domínio `mc.47flare.com`; não concluir que a rota está ausente.
- `403 Forbidden`: confirmar grants, associação de serviço, conta e recurso selecionados; não acrescentar permissões globais.
- `404 Not Found`: confirmar versão realmente carregada, Desired/Applied e rota declarada.
- `integration_not_configured`: identificar a configuração host-owned em falta; não criar credenciais no plugin.
- SSH falha: verificar alias, identidade, `StrictHostKeyChecking` e fingerprint confiável. Não aceitar uma chave nova automaticamente.
- GitHub falha: executar `gh auth status` sem mostrar segredos. Se a falha for restrita ao sandbox, testar a identidade já autorizada por execução elevada aprovada e repetir o comando oficial. Se também falhar fora dele, parar o push e preservar o commit local; nunca copiar tokens.
- Lock ocupado: esperar que a operação existente termine e revalidar versão/composição antes de repetir; não remover o ficheiro de lock.
- Wheel incompatível: comparar manifesto, Core API, entry point, dependências, port keys e hash aprovado antes de qualquer instalação.
- Composição pendente: consultar Desired/Applied/Current e logs do Core/worker; nunca escrever estados diretamente nas SQLite.

## Evidência operacional

No CT 47000, o lock foi testado entre processos e entre `flarecore` e um executor privilegiado. A release acima arrancou com Core/Gateway HTTPS 200, worker ativo e heartbeat `ok`; sete plugins tinham Desired=Applied=Ativo sob um único ID de composição. O backup anterior à publicação contém 13 SQLite operacionais em `/opt/47flare-core-standalone/backups/mc-devops-lock-20261127T-before`. O rollback de código aponta `current` para `atlas-mc-core-admin-01-b68047f` e reinicia apenas Core e worker.

O Sol concluiu um deploy real do Maily 1.7.0 e um rollback/redeploy pelo comando acima. Um agente GPT-6 Luna executou `status` e `verify`, reproduziu a falha do helper dentro do sandbox e repetiu `publish` com elevação autorizada: `Everything up-to-date`, `PUBLISHED feature/mc-devops-01 50e0f1f58bbc0325d72edc9506a9445b80455efd`. Confirmou o mesmo HEAD remoto com `ls-remote` e o SSH estrito ao CT 47000. Um segundo agente GPT-6 Luna usou só este guia para executar rollback Maily 1.7.0 → 1.6.9 e redeploy 1.6.9 → 1.7.0 pelo comando oficial; o estado final é a composição `e9b0a1cea7c7`, sete plugins Desired=Applied, Core/worker ativos e health 200. Os backups, hashes e commits de cada etapa constam de `docs/core/releases/atlas-mc-devops-maily-1.7.0.md`.

## Limite de autorização do instalador

O runtime usa a venv partilhada `/opt/47flare-core-standalone/venv`, cujo conteúdo é executado pelo Core e pelo worker. A identidade SSH atual `codex-audit` consegue executar comandos gerais no CT 47000 através de `codex-ct exec`; não constitui uma identidade restrita ao Ticker ou a outro plugin. Todos os agentes desta estação usam o mesmo utilizador Windows, keyring e acesso SSH. Um script local que aceite um nome de plugin não estabelece um limite de segurança, porque o agente poderia invocar diretamente os mesmos privilégios remotos.

O proprietário esclareceu que, neste DEV, os prompts dos agentes delimitam o plugin de cada um; não exige uma identidade SSH por plugin. A identidade partilhada continua a ter acesso administrativo geral, portanto o comando operacional não deve ser descrito como um limite de segurança por agente. O novo executor é host-owned, valida catálogo e proveniência e só toca na venv partilhada e no CT 47000. O G62 continua laboratorial e não foi ativado no DEV.

## Verificação Linux de proveniência instalada

O workflow reutilizável `.github/workflows/patricia-linux-provenance.yml` executa numa VM GitHub-hosted `ubuntu-24.04` efémera, com `contents: read`, sem secrets ou cache. As Actions estão fixadas por SHA completo; os commits e wheels alvo têm allowlist e hash pinados em `dev/linux_provenance_targets.json`, cujo próprio hash é validado pelo workflow. O job reconstrói as quatro wheels com backend PEP 517 dentro de uma venv descartável alimentada pelo lock hash-pinned `dev/linux-build-requirements.lock`, define `SOURCE_DATE_EPOCH`, instala-as em venvs temporárias com `--no-compile`, valida `RECORD`, compara os bytes instalados aos membros da wheel e verifica os wrappers. O teste host-owned apply/rollback e os testes do recibo executam como root com ficheiros temporários e ownership distinto de `flarecore`. O modo candidato `bootstrap_payload_only` (input manual ou push na branch candidata dedicada) aceita uma diferença de SHA do arquivo apenas para Servers Manager, SQL Manager e Domain Watcher, depois de duas builds repetíveis, mapa completo de membros, comparação de bytes-fonte e payload normalizado (apenas quebras de linha de `METADATA`). O input e `workflow_call` continuam com default `false`; o SHA do runtime MCP nunca pode ser contornado por esse modo. O artefacto bootstrap serve apenas para recolher os hashes Linux; deve ser pinado no manifesto e validado novamente com o modo normal antes de release. Isto valida artefactos candidatos, não prova o estado atualmente instalado no DEV nem substitui o recibo host-owned pós-instalação.

No DEV, `verify-installed` é read-only: verifica os membros instalados e `RECORD` contra pins host-owned; distingue `payload_match_*` de verificação do archive. A leitura de `direct_url.json` é apenas uma declaração gravável pelo instalador, não atesta a wheel original. `record-installed-receipt` é uma ação separada, sob lock exclusivo, que grava uma observação root:root em `private-artifact-receipts` (diretório 0700, ficheiro 0600) apenas quando o payload passa. O recibo inclui hash próprio para detetar alteração do documento, o payload observado e `archive_hash_attested=false`; não declara prova criptográfica do archive. `verify-installed-receipts` valida esses documentos root-owned e é read-only. Exemplo:

```powershell
.\dev\plugin-dev.ps1 verify-installed -Plugin servers-manager
.\dev\plugin-dev.ps1 record-installed-receipt -Plugin servers-manager
.\dev\plugin-dev.ps1 verify-installed-receipts -Plugin servers-manager
```

O receipt é uma trilha de observação host-local, não uma assinatura contra um ator root. Para provar o SHA do arquivo wheel efetivamente entregue é necessário um install receipt do deployer criado no ato da instalação com o wheel arquivado/verificado; esta alteração apenas regista o SHA esperado e eventual hash declarado por `direct_url.json` separadamente.
