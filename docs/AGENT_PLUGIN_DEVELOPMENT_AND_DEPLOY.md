# Desenvolvimento e publicação de plugins no Mission Control DEV

**Estado em 15-12-2026:** SSH, push GitHub, lock de composição/worker e comando host-owned de instalação/rollback estão operacionais no CT 47000. O executor oficial `codex-ct` também autoriza o CT 106 (`47Edge`) para diagnóstico e manutenção do Gateway/Edge. A autorização do CT 106 não amplia o destino de instalação dos plugins: deployments continuam exclusivamente no CT 47000. A validação visual autenticada continua dependente de uma sessão autorizada. Este documento distingue os resultados efetivos dos ensaios locais.

## Ambiente e identidade

- Repositório: `47Flare/mission-control`; worktrees em `C:\Users\Montas\Documents\47flare\worktrees`.
- DEV público: `https://mc.47flare.com`; Core no CT 47000.
- No Windows desta estação, o alias OpenSSH `47flare-node1` autentica a identidade `codex-audit`. A chave do host node1 foi confirmada pelo proprietário com fingerprint ED25519 `SHA256:756wEf35T1PWPAzVX9nEpHLewGmqGDJhFCOjb4f/j60`. O SSH deve usar `BatchMode=yes` e `StrictHostKeyChecking=yes`; uma chave diferente interrompe a operação.
- O acesso remoto autorizado usa `sudo -n /usr/local/sbin/codex-ct exec <CTID> -- ...` com a allowlist oficial do executor. CT 47000 é o Core/worker e destino exclusivo de instalação/rollback de plugins; CT 106 (`47Edge`) é autorizado para diagnóstico/manutenção do Caddy e encaminhamento Edge–Gateway. Confirmar sempre a identidade do container antes da operação. Não utilizar `node1.ps1`, SSH direto ao container, nem outro caminho que contorne `codex-ct`.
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

O Core DEV executa a release `atlas-resource-registry-admin-cebe89d` (commit `cebe89db923b11eff41d901646e457554fa30e6b`). `plugin-operations.lock` é um `flock` de sistema operativo distinto de `plugin-scheduler.lock`. O Core usa-o durante a composição, o worker durante callbacks/dispatch e o Plugin Manager durante mudanças de estado. O executor laboratorial também o usa durante a promoção. O ficheiro operacional pertence a `flarecore`, tem modo `0600` e fica no diretório privado da instância. Um executor privilegiado abre o ficheiro existente; não o recria com outro dono.

O lock impede intervenientes cooperantes de alterar o estado partilhado ao mesmo tempo. Ele não instala uma wheel, nem transforma o executor G62 laboratorial num instalador standalone. Não lançar `pip install` diretamente no Core web/worker nem usar `plugin-scheduler.lock` como lock de implantação.

## Instalação e rollback

`dev/plugin-dev.ps1 deploy` verifica o SHA-256 local, o commit fonte publicado no branch indicado e a igualdade de conteúdo da wheel reconstruída numa árvore limpa. Depois confirma a versão predecessor, a allowlist host-owned e o manifesto, transfere a wheel por SSH com verificação de hash no node1 e no CT, e invoca `/usr/local/sbin/47flare-plugin-deploy.py` **exclusivamente no CT 47000**. A execução é offline e não corre no processo web. O executor serializa deployments, cria backups consistentes das SQLite, instala numa cópia da venv, troca a venv com Core/worker parados, confirma health e restaura a venv anterior automaticamente em falha. Não modifica `plugins.json`, permissões ou configuração de outros serviços.

Para projetos Python em subdiretório, `deploy` aceita `-ProjectPath` (caminho relativo dentro do checkout). O valor predefinido é `.` para preservar projetos na raiz. Os subdiretórios são uma allowlist mantida no helper; atualmente `domain-watcher` pode usar `-ProjectPath domain_watcher` (a barra final também é aceite). Caminhos absolutos, traversal, junctions/symlinks e submodules na árvore de build, ou diretórios fora da allowlist são recusados. O helper reconstrói o commit publicado nessa pasta e verifica a identidade de distribuição/manifesto e o payload completo antes de continuar com as verificações e publicação normais. Exemplo:

```powershell
.\dev\plugin-dev.ps1 deploy -Plugin domain-watcher -Version 0.2.7 -Predecessor <versao-atual> -Wheel <caminho-wheel> -Sha256 <sha256> -SourceRepository <checkout> -SourceBranch <branch-publicada> -SourceCommit <commit-publicado> -ProjectPath domain_watcher
```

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

### Conta 47Flare, Maily e Domain Watcher — 15-12-2026

- Core DEV ativo (readback de 15-12-2026): release `atlas-resource-registry-admin-cebe89d` (commit `cebe89db923b11eff41d901646e457554fa30e6b`); Core e worker ativos, health público 200. Composição atual: 9/9 plugins Desired=Applied, incluindo Maily 1.8.3 e Domain Watcher 0.2.8. A validação operacional visual final do dashboard autenticado fica a cargo do proprietário.
- Core foi promovido pelo promoter seletivo oficial; backup prévio em `/opt/47flare-core-standalone/private-backups/core-atlas-resource-registry-admin-cebe89d-20261215T001501Z`, release anterior `customer-nav-core-7c91b00`. Maily 1.8.3 foi publicada pelo fluxo oficial; SHA wheel `305430d8abd86f54fa802fe4d7ae9b7210fd1635c2a40efdced081d9ea0b779c`; backup `/opt/47flare-core-standalone/backups/plugin-maily-20261215T001714Z`.
- A conta `47Flare` (`acc_575c63f9d59d4e0caaa5395fa7208662`) está ativa; `geral@47flare.com` é Administrador ativo; o Plano C v3 mantém-se ativo. O pacote técnico `47Flare Maily Capacity v2` está atribuído sem preço, grants ou serviços predefinidos, e declara limites técnicos de 100 caixas e 100,000,000,000 bytes. A UI apresenta o contratado como 93,1 GiB. Não há faturação nem notificações de cobrança configuradas. Os serviços Maily e Domain Watcher estão ativos no Core.
- Os quatro domínios `47flare.com`, `47neo.com`, `tudoligado.com` e `tudoligado.pt` permanecem associados/ativos no Maily. As oito caixas existentes foram associadas à conta 47Flare pela ação administrativa explícita do Core: seis em `47flare.com` (`support@`, `47flare@`, `all@`, `geral@`, `node1@`, `seo@`), uma em `47neo.com` (`info@`) e uma em `tudoligado.com` (`geral@`). A UI confirma 8/100 caixas e 16 GiB de quota individual atribuída. A operação gravou apenas associações no Core e declarou “Não foram alterados dados no servidor de email”; quotas reais Stalwart, caixas, passwords, DNS e faturação não foram alterados. `tudoligado.pt` continua sem caixas existentes.
- A causa do `email_entitlement_unknown` foi a ausência de limites técnicos reconhecidos para o serviço Maily da conta. Com o pacote de capacidade corretamente atribuído e os serviços ativos, a associação passou pelo fluxo oficial, sem substituir o Plano C. A mensagem da UI continua a indicar que escritas remotas no Stalwart estão bloqueadas neste âmbito; isto não impediu a associação Core-only das caixas existentes.
- O plugin Maily apresenta os quatro domínios e as oito caixas no contexto 47Flare; a revisão visual final autenticada como cliente continua pendente do proprietário. Na ficha genérica Core, os quatro domínios continuam classificados como administrativos, sem vínculo a recursos do Registry. Uma associação Maily não cria registos Domain Watcher nem associações genéricas de Registry.
- Domain Watcher permanece instalado na versão 0.2.8. A versão 0.2.9 foi preparada preservando a base 0.2.8 e publicada na branch `codex/domain-watcher-029-preserve-028`, commit `42c8b88856c6ed22cac8bf328bff48ed5ff93216`; a wheel candidata teve SHA-256 `aa95ee29ec1313e28a953339dd11330a03e9797b6091f2d771e13981bda0dfbd` e os testes focados passaram 56/56. O procedimento oficial verificou a origem e payload idêntico, mas recusou a instalação antes de transferir a wheel com `plugin_dev_host_executor_mismatch`. O helper local tem SHA-256 `4fd44e2c76aedf7e15989a07b4fd054676ec29c6787d4951ced2ceda7fef49dc`; o executor remoto reportou `3110e3b2d053fbfd3ab998b88827654e735359180be1baa504a0ceee3f9f02bd`. Não foi contornado o bloqueio nem feita instalação. Os quatro domínios ainda não estão registados como monitorizados pelo Domain Watcher.
- A consulta oficial do Servers Manager mostrou 10 alojamentos e 7 sites, todos sintéticos ou associados a contas de teste; nenhum estava associado à conta 47Flare. Alguns alojamentos são partilhados entre contas de teste. Não foi feita qualquer transferência ou alteração desses recursos por não haver um recurso identificado como pertencente à 47Flare. Não se associaram sites/alojamentos ao Domain Watcher.

### Edge e Gateway — 15-12-2026

- Acesso oficial ao CT 106 foi validado por `codex-ct exec 106 -- hostname`, que devolveu `47Edge`.
- `caddy.service` está `active/running` e `enabled`; `/opt/47edge-candidate/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile` devolveu configuração válida. Os vhosts existentes e os imports em `/etc/caddy/sites-migration/*.caddy` foram preservados.
- O vhost `core.47flare.com` encaminha os caminhos Gateway para `https://192.168.1.100:18773`, com CA de Edge, certificado de cliente e SNI configurados. O vhost Mission Control mantém `/mcp` em `192.168.1.100:18771` e o Core em `192.168.1.100:18770`.
- Causa do 502: upstream do Gateway Proxy estava apontado para `10.50.0.100:18773`, endereço não alcançável por esta rota Edge; o encaminhamento efetivo usa `192.168.1.100:18773`. A configuração em CT 106 já foi corrigida antes deste readback e o Caddy validado.
- A firewall `47flare-core-standalone-firewall.service` está `active/enabled`; a tabela nftables ativa é `inet atlas_application_gateway`. A política conserva os drops para tráfego não autorizado e permite a ligação específica CT 106 (`192.168.1.106`) → Gateway (`192.168.1.100:18773`) na interface interna. Não foram adicionadas permissões externas.
- Estado oficial `plugin-dev.ps1 -Action status`: Core, worker, Gateway Host e Gateway Proxy ativos; `PUBLIC_HEALTH 200`, `GATEWAY_HEALTH 200`. `GATEWAY_HOST_MTLS_HEALTH 400_EXPECTED` é a recusa esperada de um pedido sem certificado cliente, não uma falha de saúde.
- Não foi reiniciado nenhum container. Este readback comprova o estado atual, não um ensaio pós-reboot.

No CT 47000, o lock foi testado entre processos e entre `flarecore` e um executor privilegiado. O readback atual da release é `/opt/47flare-core-standalone/releases/atlas-resource-registry-admin-cebe89d`; Core/worker/Gateway Host/Proxy ativos, saúde pública 200 e Gateway 200. Os nove plugins têm Desired=Applied=true sob a composição `c832b42e039f`. O rollback e backups continuam a ser geridos pelos procedimentos oficiais descritos acima.

Os deployments descritos nos registos históricos acima são evidência de operações anteriores. O estado atual deve ser determinado por `plugin-dev.ps1 status`; nesta leitura, o release ativo, a composição e os nove plugins constam da secção de evidência datada de 15-12-2026.

## Limite de autorização do instalador

O runtime usa a venv partilhada `/opt/47flare-core-standalone/venv`, cujo conteúdo é executado pelo Core e pelo worker. A identidade SSH atual `codex-audit` consegue executar comandos gerais no CT 47000 através de `codex-ct exec`; não constitui uma identidade restrita ao Ticker ou a outro plugin. Todos os agentes desta estação usam o mesmo utilizador Windows, keyring e acesso SSH. Um script local que aceite um nome de plugin não estabelece um limite de segurança, porque o agente poderia invocar diretamente os mesmos privilégios remotos.

O proprietário esclareceu que, neste DEV, os prompts dos agentes delimitam o plugin de cada um; não exige uma identidade SSH por plugin. A identidade partilhada continua a ter acesso administrativo geral, portanto o comando operacional não deve ser descrito como um limite de segurança por agente. O novo executor é host-owned, valida catálogo e proveniência e só toca na venv partilhada e no CT 47000. O G62 continua laboratorial e não foi ativado no DEV.


## Platform-internal account contexts

Core API extension candidate: [`PLATFORM_CONTEXT_V1.md`](PLATFORM_CONTEXT_V1.md). This capability is useful only when a platform-owned plugin service genuinely needs a host-managed account independent of customer selection. It is not generic Superadmin bypass: host catalog mapping, `core.platform_context` approval, authenticated Superadmin, `admin:accounts:view`, active membership-free account, active exact service association, entitlements, Registry resource, and per-resource authorization are all required. The request must not provide the mapped account ID. The private catalog has a `platform_contexts` field but operational changes still require the supported host-owned configuration path and a backup/validation; `plugin-dev.ps1 deploy` does not edit this private configuration.
