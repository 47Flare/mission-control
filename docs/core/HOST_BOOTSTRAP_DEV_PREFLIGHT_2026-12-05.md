# Host Bootstrap & Lifecycle — preflight DEV, 2026-12-05

## Âmbito e decisão

Este relatório regista a CI Linux #25 e o preflight read-only autorizado ao DEV/CT 47000. Não houve instalação, configuração, restart, alteração de lock, policy, configuração, segredo, identidade ou recurso. O âmbito funcional fica congelado.

**Decisão:** a publicação/instalação DEV ainda não está pronta. O M2 foi observado ativo e os seus bytes instalados têm uma base de verificação live; o código desta branch acrescenta um target rollback-only e uma verificação pós-rollback sem receipt retroativo. Os testes focados locais passaram, com os cenários POSIX do M2 skipped nesta máquina; a CI Linux e o ensaio completo em CT descartável continuam pendentes.

## Evidência CI e laboratório

- [CI Linux #27](https://github.com/47Flare/mission-control/actions/runs/47517308103), commit `1746ea76af40e6ce4593b526194fd3ada3cca043`: workflow verde, 260/260 testes, zero skips. O job ativou testes POSIX/root do live-check M2, rejeição de tampering/receipt retroativo, recuperação sem journal, lock, Core, promoter e regressões anteriores. O M2 não cria receipt e reporta `archive_hash_attested=false`.
- [CI Linux #25](https://github.com/47Flare/mission-control/actions/runs/47510716377), HEAD `4ac7327f6d7d5240135abe137b77feb3c9343f2b`: 250 testes, zero falhas, zero skips, runner Ubuntu 24.04.
- A suite inclui `InstallRollbackReceiptTests.test_receipt_failure_restores_old_unit_and_current_release` (passou no job `linux`): em filesystem Linux temporário, parte de `current -> mcp-1111111`, injeta falha depois da ativação candidata/antes do receipt e verifica restauração do symlink e unit anteriores e remoção da release incompleta. O job também passou `test_verify_installed_accepts_the_approved_current_release` e `test_verify_installed_rejects_current_symlink_changed_mid_verification`.
- As fault-injection suites cobrem troca/restauração do symlink, unit, daemon-reload, restart, limpeza de `.current-rollback`, interrupção, estado `recovery_required` e retry idempotente. A CI usa `systemctl` simulado; não atesta units ou serviços do CT.
- O ensaio anterior CT100 realizou Core→Gateway mTLS→Host Lifecycle, install/verify MCP 0.3.0, rollback e reboot, mas o rollback terminou no baseline vazio. CT100 foi destruído. Não há demonstração de uma execução integral que instale M3 e volte ao M2 existente.
- O rollback contra `mcp-1111111` é prova de recuperação de um alvo anterior existente no filesystem de laboratório; o rollback explícito pós-instalação para a release M2 continua por validar num CT descartável.

## Preflight read-only DEV

Fonte: `dev/core-release.ps1 -Action status`, verificações HTTPS públicas e leitura read-only suportada através de `codex-ct exec 47000`. Nenhuma consulta a CT47001 ou a conteúdo de clientes.

| Área | Estado observado |
|---|---|
| Core | Release `atlas-patricia-associations-e709a51`; serviço ativo; `/core/health` 200 |
| Worker | Ativo |
| Application Gateway Host/Proxy | Ativos; endpoint público de Gateway 200 |
| Host Lifecycle | Core-control, Gateway dedicado, serviço Host e audit-retry timer ausentes/inativos |
| MCP | `mcp-bde35ee`, versão 0.2.0, serviço ativo |
| Unit MCP efetiva | SHA-256 `464ee32a18c688783338f997bd02b058695a955a286e89a3c7b48b990777fa52` |
| Helper MCP receipt-v2 | `/usr/local/sbin/47flare-mcp-host-runtime.py` ausente |
| Composição de plugins | 9/9 Desired=Applied, prefixo `9d47b67b8354`; accounting-manager 0.1.10, backup-manager 1.3.3, core2-reference 1.0.0, domain-watcher 0.2.8, maily 1.8.1, servers-manager 1.5.16, sftp-manager 0.3.5, sql-manager 0.7.27, ticker 1.4.5 |
| Lock global | Mesmo inode observado, `/run/lock/47flare-plugin-deploy.lock`, `root:root 0600`, inode 3 |
| Regra tmpfiles atual | Regra antiga recria `root:root 0600` |
| Catálogo/receipt M2 | Não existe receipt v2; bytes do M2 ativo não foram verificados por helper MCP |

O lock candidato requer `root:flarecore 0640`. O bootstrap candidato migra ownership/mode **no mesmo inode**, segurando flock exclusivo e recusando lock ocupado, symlink, inode inesperado ou falha. A migração não foi executada. A regra tmpfiles nova tem de corresponder ao contrato antes do reboot; a prova CI de persistência não valida o ficheiro atual do CT.

## Proveniência MCP 0.3.0

| Objeto | Identificador | SHA-256 |
|---|---|---|
| Release MCP | `mcp-07b618f` | — |
| Commit do builder/manifesto do bundle | `f7a1c379c924e046742b0286a3a5c979fdd80095` | — |
| Bundle tar.gz | `mcp-actions-a.tar.gz` | `a51f01d4e52c1770ab9bd108569287187a021446c666851af1a77887f406fc85` |
| Commit fonte da wheel MCP | `07b618f7906622cc89cd8e084188eaa9c4c5c649` | — |
| Wheel MCP | MCP 0.3.0 | `8a87ace43c9bc156322e817680208fce15fec49f86500a03267846268bc56a8d` |
| ZIP do artifact GitHub #19 | Transporte de bundle/wheels/provenance | `99cc3a8f2b7d9f02a6230af66c8f9e30a3d9791b396984b1246ef2cc1c6b8806` |

Os três digests são sujeitos distintos. O receipt declara `archive_hash_attested=false`; manter esse valor. O pacote é candidato conhecido do CI, mas não está staged no host. O bootstrap DEV final ainda requer manifesto completo com SHA dos ficheiros de ambiente/certificados efetivamente gerados e approval Ed25519 de uso único. Não criar nem assinar material real nesta fase.

## Predecessor M2 — proveniência observada

A leitura read-only ao CT verificou a release ativa `mcp-bde35ee` sem alterar o host. O wheelhouse contém 30 wheels; todos correspondem a name/version/hash do lock ativo, cujo SHA-256 é `1eb258842436bc78a2097256d8688b9bd037b415c71dca94a213ca994cf78979`. A wheel MCP 0.2.0 tem 5,915 bytes e SHA-256 `cb64b1a0a9b134a95b3f26519e6924203a28337e96438db254788fd9440b2653`. O `.dist-info/RECORD` ativo foi verificado (16 entradas, zero divergências); os sete membros não-RECORD da wheel foram comparados com os ficheiros instalados; três ficheiros de fonte coincidem com o commit `bde35ee4e9902201896ddb19e6645064e8bfc59e`. A unit ativa tem SHA-256 `464ee32a18c688783338f997bd02b058695a955a286e89a3c7b48b990777fa52`.

Isto confirma uma base live verificável para rollback; não comprova o arquivo histórico M2 nem permite criar um receipt retroativo. O candidate agora separa `LEGACY_MCP_PREDECESSORS` de releases instaláveis e só expõe o M2 para rollback/verify. O verificador live tem de confirmar lock e wheelhouse, conteúdo da wheel vs instalação, RECORD, source members, unit efetiva e serviço ativo. O resultado comunica `receipt_present=false` e `archive_hash_attested=false`.

## Unit e preservação do rollback

A unit ativa observada tem SHA `464ee32a...fa52`. O snapshot anterior comparou a unit candidata `a83b304d...4766`: a única diferença textual é `Description` (“read-only” → “versioned release”). User/Group `flarecore`, `WorkingDirectory`, `EnvironmentFile`, ExecStart*, hardening, capabilities, restart policy, timeouts, umask e dependências mantêm-se. Esta comparação de ficheiro não substitui `systemctl show`/`DropInPaths` efetivos do CT; fazer novamente no preflight imediatamente antes da operação. As quatro units Host Lifecycle e o audit retry timer continuam ausentes/inativos.

Release MCP atual: `mcp-bde35ee`; release adicional em disco: `mcp-fb01a1a`. Backups privados observados incluem `mcp-host-20261130T042800Z-7e519605` e `mcp-host-20261130T040324Z-ccd858d4`. Preservar todas essas releases/backups; não as limpar. O bundle histórico M2 documentado é `f535ec35853632bc16684bf3470ac896a9fafb3b662078f6479c909bfc3b7b39`, source commit documentado `bde35ee4e9902201896ddb19e6645064e8bfc59e`; o artifact histórico não foi localizado no artifact store durante a ronda anterior. Portanto estes valores não bastam para atestar o conteúdo M2 atualmente instalado.

## Core seletivo e preservação dos plugins

`e709a51` é a release ativa e ancestral da branch candidata. A diferença Core contém exatamente estes 13 paths:

```text
core/assistant_action_policy_config.py
core/assistant_action_store.py
core/assistant_actions.py
core/audit_center.py
core/deployment_lock.py
core/external_oauth.py
core/host_lifecycle_gateway.py
core/local_auth.py
core/plugin_admin.py
core/plugin_artifact_executor.py
core/plugin_worker.py
core/service_entitlements.py
core/standalone.py
```

O plano de promoção deve usar o promoter oficial com `ExpectedCurrent=atlas-patricia-associations-e709a51`, manifesto e exatamente estes paths revistos. A promoção cria release a partir da cópia ativa e aplica os blobs selecionados; não reconstruir nem substituir a árvore/plugin manifest/configuração. Fazer preflight local+host imediatamente antes. A nova release Core precisa confirmar Core/worker/Gateway Host/Proxy e os mesmos nove plugins Desired=Applied após promoção. Não publicar agora.

## Procedimento proposto para a futura operação DEV

1. Repetir `status` e preflight read-only. Exigir Core/worker/Gateway Host/Proxy ativos, health 200, composição coerente, current MCP `mcp-bde35ee`, backup legível, unit e drop-ins esperados, nenhum `recovery_required` e lock global não ocupado. Não iniciar se qualquer item divergir.
2. Confirmar fora de banda snapshot imutável, CI Linux exata, bundle/manifest e fingerprints das chaves de manifesto e approval. O pacote deve fixar o helper, agente, launcher, Core/Gateway/Host config, trust/certificados, units/target, tmpfiles, retry timer, EnvironmentFiles e bundle M3. Os hashes dos segredos de ambiente são produzidos apenas durante o bootstrap administrativo e entram no manifesto assinado; nunca registar seus valores.
3. Na janela administrativa, sob acesso local root e sem writers ativos, provisionar trust uma só vez; a aprovação Ed25519 é separada, curta, assinada por request ID e manifest ID. Invocar somente `admin_cli provision-trust` e depois `bootstrap` com IDs fixos. Exigir backup ID, estado `succeeded`, units esperadas e lock migrado sem alterar inode. Não executar a partir de checkout mutável.
4. Publicar o overlay Core seletivo descrito acima pelo procedimento oficial e verificar health/composição antes de iniciar os daemons Host Lifecycle. O pacote inicia só units fixas e entrega o audit retry timer. Exigir mTLS e Core authorization antes de qualquer operação de lifecycle.
5. Instalar M3 por uma lease Core autorizada; exigir operação `succeeded`, receipt v2, payload/wrappers/unit verificados e `archive_hash_attested=false`. Executar `verify-installed`, health MCP, callback de auditoria/outbox e confirmar novamente Core/worker/Gateway Host/Proxy + 9/9 plugins.
6. O catálogo candidato contém M2 apenas para `rollback` e `verify`, identificado pela wheel observada (não por um bundle histórico alegado). O rollback usa o backup da operação M3, restaura atomicamente `current` e bytes/ownership/mode da unit, executa `daemon-reload`, reinicia e só reporta sucesso após o live check M2. A sequência explícita M3→M2 e falha de instalação M3→recuperação M2 ainda precisam de ensaio Linux/CT; até isso passar, **não emitir instalação**. Preservar configuração/dados e backups; não restaurar SQLite.
7. Em sucesso ou rollback, confirmar estado terminal no ledger/outbox, evento entregue ao Core e resultado de `status`. Em recuperação incompleta exigir `recovery_required`, parar novas ações e conservar journal, marker, `.current-rollback`, release e backup.

## Bloqueios antes da instalação

1. **Rollback M2 no código:** catálogo rollback-only, live-check sem receipt retroativo e recuperação sem journal passaram CI Linux #27 com testes POSIX ativos. Falta execução completa contra um predecessor M2 em CT descartável.
2. **Prova laboratorial:** CI #25 prova recuperação filesystem para release anterior; o CT100 anterior provou ciclo apenas até baseline vazio. Não existe ainda ensaio isolado integral de install M3 → verify → rollback explícito M2 → verify nem falha de instalação M3 com recuperação para M2.
3. **Lock atual:** contrato ativo `root:root 0600` diverge de `root:flarecore 0640` e tmpfiles atual também diverge. Migração in-place ainda não foi executada/provada no inode real; exige janela exclusiva e não alterar/substituir inode.
4. **Composição host:** services Host Lifecycle, Gateway dedicado, Core-control e audit retry timer não existem ativos no CT; bootstrap e certificado/catalog binding precisam de approval operacional e execução.
5. **Bootstrap final:** os hashes definitivos de arquivos com chaves/certificados/env não podem ser fechados antes da geração administrativa sintética/DEV própria. Não usar os certificados de laboratório.
6. **Receipt M2:** continua ausente por design. O live check candidato verifica a instalação sem fabricar receipt; o histórico do bundle M2 não está atestado.

Até fechar os itens 1–4 e a prova laboratorial, a recomendação é manter MCP 0.2.0 ativo e não iniciar bootstrap/publicação/instalação. Este relatório não autoriza qualquer alteração ao DEV.

## Sequência do lock e writers

O estado observado ainda é o contrato legado `root:root 0600`; a regra tmpfiles efetiva também está legada. O provisionador administrativo tem uma migração in-place limitada: abre o caminho fixo sem seguir symlink, valida o inode e contrato legado/novo, adquire `flock(LOCK_EX|LOCK_NB)`, confirma device/inode, aplica `fchown(root:flarecore)` e `fchmod(0640)` no descritor já aberto e faz `fsync`. Não renomeia nem substitui o inode. Se o processo não conseguir migrar, restaura owner/mode do mesmo descritor ou declara `recovery_required`.

A compatibilidade é por ordem de corte, não por duplo contrato permanente. `core/deployment_lock.py` usado por Core plugin admin/artifact executor/worker, Caddy route updates, MCP e Host Lifecycle aceita apenas `root:flarecore 0640` e falha fechadamente antes da migração. O Core release promoter conhece ambos os contratos no período de transição e usa o mesmo inode; o wrapper de standalone plugin deployment passa pelo `deployment_lock` estrito. A migração precisa ocorrer numa janela sem operação já em andamento; os writers concorrentes que abrem o inode e usam flock continuam serializados no mesmo inode. Se o lock estiver ocupado, abortar e repetir em janela administrativa, sem apagar/criar/substituir o ficheiro.

Após a migração, instalar a regra tmpfiles `f /run/lock/47flare-plugin-deploy.lock 0640 root flarecore - -` antes do reboot. O tipo `f` preserva o objeto existente e corrige modo/owner; no arranque após reboot, `/run` é recriado e tmpfiles cria o lock com o contrato novo. Testes Linux existentes cobrem migração e writers concorrentes sobre filesystem temporário; a migração e persistência pós-reboot no host DEV ainda não foram executadas.

## Material e manifesto DEV

O bundle M3 candidato, manifesto/hash, source commits e os 13 Core paths seletivos estão identificados acima. O manifesto final de bootstrap DEV não pode ser assinado ainda: inclui os hashes dos certificados/chaves, configs e EnvironmentFiles que só serão criados durante o provisionamento administrativo no host. A intervenção humana mínima é provisionar as duas chaves públicas aprovadas por canal independente, assinar o manifesto/approval de uso único num signer administrativo separado e operar a primeira invocação local root/TTY. Não gerar nem copiar chaves privadas DEV neste checkout. O bootstrap só deve receber os blobs com SHA fechados e material DEV aprovado; nenhum segredo vai para logs.

O wrapper MCP atualmente observado no M2 tem SHA-256 `eaf590db75d78134e75672ca5c1e726645076d6121cac3f086ed8f62a1dfb356`, owner/mode `root:root 0755`. Esse é um pin do byte observado no host para rollback e não prova build/source do wrapper legado.

## Atualização CT100 — primeira operação autorizada (2026-12-05)

CT100 foi utilizado apenas como laboratório isolado. O Core→Gateway mTLS→Host Lifecycle autenticado concluiu um live-check M2 (`mcp-bde35ee`, sem receipt retroativo, `archive_hash_attested=false`) e entregou o evento de auditoria. A tentativa de instalação M3 terminou em `recovery_required` no ledger, sem backup ID nem journal do helper. O `current` permaneceu em M2, sem `.current-new`, `.current-rollback` ou recovery marker. Uma verificação live independente voltou a confirmar M2: lock 30/30, 3 source members, 7 wheel members, 3 console scripts; `receipt_present=false` e `archive_hash_attested=false`. A outbox não tem eventos pendentes.

A causa imediata observável no helper é que o seu preflight de discovery público devolve status 0 no CT sem rota externa; este check ocorre antes da criação do backup/journal. Também foi confirmado que `MCP_BIND_HOST` no pacote de laboratório é `127.0.0.1`, enquanto o helper aceitava apenas `192.168.1.100`. A discovery local fixa `http://127.0.0.1:18770/.well-known/oauth-authorization-server` respondeu 200 e declarou o issuer esperado. A comparação dos pins M2 entre adapter, runtime da release e helper instalado não encontrou diferenças; os repetidos `mcp_legacy_predecessor_pins_mismatch` no journal pertencem aos arranques anteriores à atualização Core d77, antes do live-check M2 bem-sucedido.

O patch candidato mantém apenas os dois binds literais `192.168.1.100` e `127.0.0.1`; o primeiro continua a usar discovery HTTPS público e o segundo usa apenas o endpoint local fixo. Outros binds, incluindo `0.0.0.0`, continuam rejeitados. Os testes locais `deploy/mcp` passaram 76/76; 37 cenários POSIX/root foram skipped no Windows. CI Linux ainda é necessária para esta alteração. O ledger da tentativa permanece em `recovery_required`; não emitir nova instalação. Primeiro atualizar o helper pelo bootstrap administrativo aprovado, verificar M2 novamente e reconciliar a operação sem journal via ação Core autorizada; depois retomar os cenários A e B.
