# Host Bootstrap & Lifecycle — arquitetura candidata v1

**Estado:** candidata local com teste sintético end-to-end Core→Gateway→Host por mTLS; sem processo operacional composto, bootstrap instalado, promoção, instalação ou alteração no CT.

**Referências:** Plugin Contract 1.0, Core API 1.1.0, Plugin Lifecycle v1 (executor ainda laboratorial), MCP runtime 0.3.0 receipt v2.

**Objetivo:** fornecer uma única fronteira host-owned para lifecycle de componentes privilegiados, com bootstrap inicial fora do próprio lifecycle.

## Decisão arquitetural

Criar um plano de controlo **DevOps Gateway Host Lifecycle**, separado do Application Gateway de dados. Reutilizar do Core/Gateway os padrões de mTLS, identidade de peer, autorização tipada e revalidada, prevenção de replay, operações idempotentes e auditoria. O Application Gateway existente (`core/application_gateway.py`) autoriza operações sobre serviços/recursos e sessões de aplicação; não deve receber uma rota root nem tornar-se um broker de comandos do sistema operativo.

O ponto de execução é um dispatcher host-owned, root-owned e sem interface de shell. O Core transforma uma autorização live numa lease curta, assinada e vinculada ao ator pseudonimizado, ação, componente, digest da intenção, geração desejada, revisão de política, nonce e request ID. O Gateway dedicado valida a lease e peer mTLS, e o dispatcher verifica assinatura, audience, tempo, âmbito, nonce, digest e release aprovada; depois adquire o lock global já existente e chama exclusivamente o adapter compilado para aquele componente e ação.

```text
Operador/Admin ── sessão + CSRF ──> Core Authorization
       │                                │ Core assina lease após autorização live
       │                                ▼ mTLS dedicado
       └── resultado/status <── DevOps Gateway (valida lease, revalida Core)
                                      │ mTLS dedicado, destino fixo
                                      ▼
                               Host Lifecycle Dispatcher
                                                ├── catálogo host-owned
                                                ├── lock global de deployment
                                                ├── ledger + outbox duráveis
                                                └── adapters fixos (MCP, outros)
                                      │ mTLS: revalidação e outbox
                                      └────────────────────────────> Core / Audit Center
```

O pedido não contém caminho, URL, comando, nome de serviço systemd, argumentos de processo, utilizador, nem conteúdo de ficheiros. Um adapter recebe apenas um `HostOperationIntent` validado e um objeto de release imutável do catálogo host-owned.

## Fronteiras de confiança e contratos

### Lifecycle posterior ao bootstrap

O contrato de lifecycle é `component_id`, uma ação fixa (`install`, `verify`, `rollback`, `recover`), `release_id`, hash aprovado do artefacto, chave de idempotência, request ID e geração desejada. `rollback` e `recover` exigem referência a uma operação anterior do mesmo principal; o host confere a referência e o estado no ledger. Campos extra são recusados.

O Core valida sessão Superadmin e CSRF, chama o serviço Core Authorization para a permissão exata `admin:host-lifecycle:<action>`, e só então emite uma lease Ed25519 de validade curta com issuer `mission-control-core`, audience fixa, nonce, session version, gateway/host, release/hash e digest da intenção. A operação também tem de constar no allowlist privado do Core. O DevOps Gateway é separado do Application Gateway: autentica o certificado Core por mTLS, verifica a assinatura e binding da lease, chama o callback mTLS Core para revalidar sessão/permissão/revisão e encaminha apenas a intenção tipada ao host fixo. O host volta a revalidar com o Core depois de adquirir o lock. O TTL reduz, mas não elimina, a janela de revogação; execução não pode ser enfileirada para depois do prazo da lease.

O dispatcher revalida o prazo e autorização depois de adquirir o lock. Usa o inode existente em `/run/lock/47flare-plugin-deploy.lock` e falha fechado se este não existir, for symlink, não for regular, ou tiver owner/mode inesperados. Não cria/substitui o inode. O ledger fixo em `/var/lib/47flare-host-lifecycle/operations.sqlite3` mantém estados, anti-replay, chaves de idempotência e outbox numa transação local. O estado terminal distingue `succeeded`, `failed` (rejeição sem mutação) e `recovery_required` (resultado incerto ou recuperação incompleta). A outbox contém somente identidade pseudonimizada, policy revision, componente, ação, release, hashes e reason codes allowlisted; não contém tokens, credenciais, URLs, paths ou dados de cliente. A entrega ao sink canónico Core usa mTLS, chave idempotente e confirmação transacional no mesmo SQLite da auditoria; o host preserva a outbox até receber aceitação.

O inventário local dos writers que abrem `/run/lock/47flare-plugin-deploy.lock` encontrou `dev/standalone_plugin_deploy.py`, `deploy/mcp/host_runtime.py`, `core/assistant_action_policy_config.py`, `core/plugin_artifact_executor.py` e este dispatcher. Isso demonstra o uso do mesmo caminho em código, mas não prova inode/permissões em execução.

| Writer/operação | Lock observado | Relação com Host Lifecycle |
|---|---|---|
| Standalone plugin deploy | `/run/lock/47flare-plugin-deploy.lock` | Mesmo caminho; partilha depende do inode e das permissões no host. |
| MCP runtime install/verify/rollback | `/run/lock/47flare-plugin-deploy.lock` | Mesmo caminho; o adapter interno usa token para não reabrir o lock adquirido pelo dispatcher. |
| Assistant action policy config | `/run/lock/47flare-plugin-deploy.lock` | Mesmo caminho; concorrência efetiva ainda precisa de prova Linux. |
| Plugin artifact executor | `/run/lock/47flare-plugin-deploy.lock` em parte dos caminhos | Mesmo caminho no caminho de promoção; mapear todos os fallbacks antes de operação. |
| Core plugin admin e worker/composição | `PluginOperationLock` por instância (`plugin-operations.lock` / `plugin-composition.lock`) | Não usa o inode global. Pode concorrer com instalação/runtime MCP; falta lock hierárquico comum e teste de ordem/deadlock. |
| Caddy route update | `/run/lock/47flare-mcp-caddy.lock` | Lock distinto; ainda não foi provado se partilha ficheiros/serviços com operações deste dispatcher. |
| Core release promoter | Não localizado nesta árvore | Caminho, lock e interação não confirmados; manter como writer concorrente desconhecido. |

Conclusão: o lock do dispatcher cobre writers que comprovadamente abrem o mesmo caminho, mas não cobre todos os estados Core/worker nem o updater Caddy. Antes de bootstrap operacional, é necessário provar o inode/perms em Linux, integrar a coordenação entre locks global e por instância com ordem fixa, e inspecionar o promoter Core pelo seu repositório/runbook oficial. O teste Linux da workflow corre sob root num runner efémero e usa apenas um inode temporário; não representa a topologia do CT.

### Bootstrap inicial independente

O bootstrap **não é uma ação do lifecycle dispatcher**. O serviço de lifecycle não instala nem substitui o verificador que confia nele. `bootstrap_executor.py` é agora uma implementação candidata out-of-band: não abre listener de rede; recebe só IDs fixos; verifica assinatura Ed25519 do manifesto e uma aprovação administrativa separada; confere hashes dos artefactos e exige os três destinos ausentes (bootstrap inicial apenas; atualizações ficam no lifecycle); usa o inode global já existente; grava snapshots e estado de recuperação root-only; troca ficheiros por `os.replace`; instala a unit fixa com `daemon-reload`, restart e health check; e tenta remover a instalação parcial e restaurar o estado ausente se uma etapa falhar. O estado `recovery_required` e backups são preservados quando a recuperação também falha. `archive_hash_attested` permanece `false`.

Não foi encontrado neste checkout um bootstrap updater host-owned autorizado nem um DevOps Gateway executor genérico. `dev/plugin-dev.ps1` cobre status/verify/publish/deploy de plugins, o promoter Core restringe overlays a `core/`, e `core/plugin_artifact_executor.py` não instala pacotes nem serviços. O candidato de código não deve ser executado: ainda falta composição administrativa real para `BootstrapApprovalVerifier`, provisionamento inicial independente do trust file fixo `/etc/47flare/host-lifecycle/bootstrap-trust.json`, preparação root-owned das pastas de artefactos/backups, empacotamento/revisão dos bytes de destino e execução Linux real num host descartável. A criação inicial do dispatcher, chaves públicas, unit e trust store continua dependente de uma operação de provisionamento administrativo fora do Gateway. Não improvisar SCP, SSH/root genérico ou instalar o updater através da própria interface que ele pretende estabelecer.

`bootstrap_contract.py` continua a definir o contrato de intenção e os target IDs; `bootstrap_executor.py` implementa writer, verificação Ed25519 e transação reversível, mas as portas de confiança/aprovação e o provisionador administrativo não estão compostos. É uma candidata para revisão e testes em sandbox, não uma via aprovada para provisionar o CT/DEV.

## MCP Runtime 0.3.0 — primeiro adapter

O adapter candidato `deploy/host_lifecycle/mcp_adapter.py` só chama funções tipadas de `deploy/mcp/host_runtime.py`, usando um token privado de lock in-process para evitar reacquirir o mesmo `flock`. O CLI não recebe nem expõe esse token. O artefacto vem de um caminho local constante. O catálogo do host confere a aprovação do helper antes de permitir dispatch.

| Evidência | Valor | Significado |
|---|---|---|
| Release | `mcp-07b618f` | identidade host-owned |
| Commit do bundle builder | `f7a1c379c924e046742b0286a3a5c979fdd80095` | proveniência do manifesto/bundle |
| SHA-256 do bundle | `a51f01d4e52c1770ab9bd108569287187a021446c666851af1a77887f406fc85` | bytes do bundle tar.gz |
| Commit fonte da wheel MCP | `07b618f7906622cc89cd8e084188eaa9c4c5c649` | proveniência distinta da wheel |
| SHA-256 da wheel MCP | `8a87ace43c9bc156322e817680208fce15fec49f86500a03267846268bc56a8d` | bytes da wheel MCP |
| Digest do ZIP do artifact GitHub #19 | `99cc3a8f2b7d9f02a6230af66c8f9e30a3d9791b396984b1246ef2cc1c6b8806` | envelope de transporte com wheels/report; não é bundle nem wheel |
| `archive_hash_attested` | `false` | o host receipt não é uma atestação externa do arquivo |

Estes valores são evidência anterior fornecida para a missão, não uma leitura do CT nesta execução. Os três hashes identificam objetos diferentes e não podem substituir-se. O receipt pode afirmar que o host observou e verificou bytes locais e o conteúdo instalado, mas deve continuar a guardar `archive_hash_attested=false` enquanto não houver atestação verificável do arquivo no host.

O adapter habilita `install`, `verify` e `recover` para a release aprovada. Rollback para uma release anterior só é permitido se essa release tiver entrada separada no catálogo host-owned com os próprios bundle hash/source pins; o hash anterior ativo ainda não foi fornecido nesta candidata. Nenhum fallback aceita uma release/arbitrary digest enviado pelo Gateway.

## Implementação candidata e estado

O código em `deploy/host_lifecycle/` contém parser estrito, verifier de lease Ed25519, catálogo fechado MCP 0.3.0, lock existente, ledger/outbox, dispatcher, listener mTLS Gateway separado, listener mTLS host, Core revalidation/audit callbacks e adapter MCP 0.3.0. `core/host_lifecycle_gateway.py` compõe a autorização Superadmin/CSRF, assinatura de lease e listener mTLS de controlo Core; `core/standalone.py` monta a rota opcional e comando isolado do callback. O teste `test_mtls_e2e.py` usa a autenticação local Core real e certificados efémeros para atravessar Core→Gateway→Host e entregar/repetir audit outbox sem duplicar. A workflow Linux executará também os testes de provenance/rollback MCP como root, todos confinados a diretórios temporários. Ainda não há systemd unit/processo Gateway ou Host, composição host root-owned, configuração real assinada do catálogo, bootstrap executor, Linux CI result nem instalação; logo a integração é candidata demonstrável, não operacional.

O caminho de bootstrap e o `HostLifecycleCatalog` são atualmente objetos construídos por código confiável, não configuração mutável em runtime. Antes do uso, aprovações precisam de ser carregadas de uma fonte root-owned com assinatura/hash e revisão, não de request ou database editável pelo serviço.

## Testes locais da candidata

Os testes exercitam shape fechado, lease/issuer/audience/digest/expiração/replay, pins, idempotência, outbox sanitizada, erro incerto como `recovery_required`, referência de rollback sem mutação, lock sem criação de inode, mTLS real entre os três serviços, autorização Core local, negativa de peer sem certificado e entrega idempotente à auditoria Core. O workflow Linux `host-bootstrap-lifecycle-linux.yml` passou no HEAD `744fb3e` com 135 testes, zero falhas e zero skips. O executor administrativo novo ainda só tem testes unitários em Windows; exige CI Linux de seguimento e teste POSIX de filesystem ownership/systemd simulado antes de ser considerado candidato pronto. A CI usa root apenas em diretórios temporários; não prova o inode nem a configuração do CT. Não houve acesso ao CT, alteração DEV ou instalação.

## Plano de integração

1. **Bootstrap owner**: DevOps define e revê o mecanismo administrativo independente, raiz de confiança, ownership/mode dos artefactos, backups, rollback e audit receipt; provisiona o primeiro dispatcher sem passar pela futura API lifecycle.
2. **Gateway**: compor como serviço separado do Application Gateway e executá-lo com identidade sem root; configuração fixa de peers/hosts/certificados, capability por ação, autorização Core e confirmação onde a policy exigir.
3. **Host transport**: provisionar listener mTLS separado na rede de gestão. A execução do dispatcher precisa de acesso privilegiado limitado, pelo que o bootstrap deve definir serviço root-owned isolado e adapters fixos antes de o iniciar. Validar certificado cliente, tamanho/schema, rate limits e anti-replay.
4. **Composition root**: carregar configuração/catálogo privados e pins aprovados; ligar MCP adapter 0.3.0; passar lock/ledger fixos; nenhum request escolhe adapter, path ou release.
5. **Lock inventory**: confirmar o promoter Core e todo escritor host em ambiente alvo; converter os divergentes para o mesmo inode ou documentar locks hierárquicos e ordem fixa; executar o root CI de concorrência e uma prova isolada Linux.
6. **Audit delivery**: o código já envia a outbox por mTLS e Core deduplica dentro do sink transacional. Ainda falta configurar unidade/monitorização/retry periódico do sender; uma chamada de operação faz flush best-effort e devolve `audit_delivery=pending` se houver backlog.
7. **Validação antes do DEV**: suite Linux root + subprocessos; harness de Gateway/mTLS; receipt real em ambiente descartável; failure injection e rollback; análise do systemd unit; verificação de Core/Gateway/worker; revisão independente e autorização específica de instalação. Só então planejar um rollout DEV; esta missão não o autoriza.
8. **Expansão**: adicionar componentes apenas por adapter próprio, manifest e teste de rollback. Ex.: Core release, plugins ou serviços requerem actions específicas; não há adapter universal que traduza nomes em comandos.

## Decisão

Adotar o plano separado DevOps Gateway + dispatcher host-owned fixo e manter bootstrap inicial fora do lifecycle. A candidata já demonstra autorização Core, transporte mTLS dedicado, catálogo fixo MCP 0.3.0 e auditoria/outbox num E2E local com certificados sintéticos. Continua **não operacional**.

| Requisito | Estado | Evidência / bloqueio |
|---|---|---|
| Autorização Core live | Candidata demonstrada | Superadmin sintético, sessão-version, permissão por ação, allowlist Core, lease assinada e revalidação Gateway/host no teste E2E. Não está composta no runtime DEV. |
| Listener Gateway mTLS dedicado | Código e E2E demonstrados | Listener independente do Application Gateway, peer certificate pin e TLS ≥1.2. Falta unit/configuração instalada e execução Linux real. |
| Catálogo autenticado | Pins demonstrados | Core assina release/hash; Gateway e host verificam binding; host catalog MCP confere bundle, source e wheel pins. A configuração assinada/root-owned do catálogo em operação ainda não existe. |
| Lock global | Implementado, não provado integralmente | Dispatcher usa inode já existente e recusa symlink/owner/mode inválido. Concorrência dos demais publishers, promoter Core e Caddy permanece por inventariar; teste root só correrá no workflow Linux. |
| Auditoria/outbox | E2E local demonstrado | Outbox durável no host, envio mTLS, sink Core transacional/idempotente e replay testado. Falta scheduler/monitor de retry permanente e confirmação no sistema Logs em execução. |
| Bootstrap inicial independente | Bloqueado | Só existe contrato de manifest/target IDs. Não existe executor administrativo aprovado nem raiz de confiança provisionada; não criar via ad hoc. |
| Linux e host lifecycle real | Pendente | Workflow permanente foi acrescentado, mas não correu porque a branch não foi publicada. WSL local está bloqueado por acesso do ambiente. |
| MCP 0.3.0 em CT 47000 | Fora do âmbito | Nenhuma leitura/mutação, instalação, configuração ou ativação foi efetuada. |

Próximos gates: executar o workflow Linux sem publicar código de runtime, rever todos os escritores do lock, definir a operação administrativa de bootstrap independente, compor o serviço Gateway e Host com units/catálogos root-owned e validar a recuperação numa máquina Linux descartável autorizada. Só depois de aprovação operacional própria poderá ser preparado um plano de instalação MCP; esta missão não autoriza isso.
