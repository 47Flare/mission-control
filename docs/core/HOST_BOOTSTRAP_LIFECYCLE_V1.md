# Host Bootstrap & Lifecycle — arquitetura candidata v1

**Estado:** implementação candidata local; sem listener, promoção, instalação ou alteração no CT.

**Referências:** Plugin Contract 1.0, Core API 1.1.0, Plugin Lifecycle v1 (executor ainda laboratorial), MCP runtime 0.3.0 receipt v2.

**Objetivo:** fornecer uma única fronteira host-owned para lifecycle de componentes privilegiados, com bootstrap inicial fora do próprio lifecycle.

## Decisão arquitetural

Criar um plano de controlo **DevOps Gateway Host Lifecycle**, separado do Application Gateway de dados. Reutilizar do Core/Gateway os padrões de mTLS, identidade de peer, autorização tipada e revalidada, prevenção de replay, operações idempotentes e auditoria. O Application Gateway existente (`core/application_gateway.py`) autoriza operações sobre serviços/recursos e sessões de aplicação; não deve receber uma rota root nem tornar-se um broker de comandos do sistema operativo.

O ponto de execução é um dispatcher host-owned, root-owned e sem interface de shell. O Gateway transforma uma decisão de autorização Core numa lease curta, assinada e vinculada ao ator pseudonimizado, ação, componente, digest da intenção, geração desejada, revisão de política, nonce e request ID. O dispatcher valida assinatura, audience, tempo, âmbito, nonce, digest e release aprovada; depois adquire o lock global já existente e chama exclusivamente o adapter compilado para aquele componente e ação.

```text
Operador/Admin ── autorização tipada ──> DevOps Gateway
       │                                     │ mTLS + lease curta assinada
       │                                     ▼
       └── resultado/status <── audit/outbox <── Host Lifecycle Dispatcher
                                                ├── catálogo host-owned
                                                ├── lock global de deployment
                                                ├── ledger + outbox duráveis
                                                └── adapters fixos (MCP, outros)
```

O pedido não contém caminho, URL, comando, nome de serviço systemd, argumentos de processo, utilizador, nem conteúdo de ficheiros. Um adapter recebe apenas um `HostOperationIntent` validado e um objeto de release imutável do catálogo host-owned.

## Fronteiras de confiança e contratos

### Lifecycle posterior ao bootstrap

O contrato de lifecycle é `component_id`, uma ação fixa (`install`, `verify`, `rollback`, `recover`), `release_id`, hash aprovado do artefacto, chave de idempotência, request ID e geração desejada. `rollback` e `recover` exigem referência a uma operação anterior do mesmo principal; o host confere a referência e o estado no ledger. Campos extra são recusados.

O Gateway verifica autenticação, autorização explícita e estado atual da política, associa a lease ao peer mTLS e à operação exata e revalida o grant no momento de emitir a lease. A lease é Ed25519, tem validade máxima de 120 segundos, audience e issuer fixos, nonce de uso único e digest da intenção. A autorização não é um token genérico para o host. A validade curta limita, mas não elimina, a janela de revogação depois de emitida; uma integração de produção deve revalidar a autorização no Gateway imediatamente antes da emissão e não permitir filas que preservem leases expiradas.

O dispatcher revalida o prazo da lease depois de adquirir o lock. Usa o inode existente em `/run/lock/47flare-plugin-deploy.lock` e falha fechado se este não existir, for symlink, não for regular, ou tiver owner/mode inesperados. Não cria/substitui o inode. O ledger fixo em `/var/lib/47flare-host-lifecycle/operations.sqlite3` mantém estados, anti-replay, chaves de idempotência e outbox numa transação local. O estado terminal distingue `succeeded`, `failed` (rejeição sem mutação) e `recovery_required` (resultado incerto ou recuperação incompleta). A outbox contém somente identidade pseudonimizada, policy revision, componente, ação, release, hashes e reason codes allowlisted; não contém tokens, credenciais, URLs, paths ou dados de cliente. A entrega à Central de Logs ainda precisa de um sender host-owned com mTLS, retry e marcação idempotente.

Para operação real, devem ser inventariados e migrados todos os writers concorrentes para o mesmo lock. A inspeção deste checkout encontrou `dev/standalone_plugin_deploy.py` a usar o lock global, mas encontrou locks separados MCP/Caddy e não confirmou que o promoter Core ou todos os demais escritores usem o mesmo inode. Logo a serialização global é uma condição de integração, não uma propriedade já provada.

### Bootstrap inicial independente

O bootstrap **não é uma ação do lifecycle dispatcher**. O serviço de lifecycle não instala nem substitui o verificador que confia nele. A confiança inicial precisa de uma operação administrativa independente, por exemplo provisionamento da imagem/host ou uma execução administrativa aprovada e auditada. Essa operação deve receber um manifesto assinado por uma raiz de confiança independente e usar apenas IDs de destino fixos, mapeados internamente a caminhos/owner/mode; criar backup privado; escrever por ficheiro temporário no mesmo filesystem e `rename` atómico; conferir hash, owner e mode; instalar/chamar `daemon-reload` apenas se necessário; iniciar e verificar health; e restaurar backup se qualquer check falhar.

Não foi encontrado neste checkout um bootstrap updater host-owned autorizado nem um DevOps Gateway executor genérico. `dev/plugin-dev.ps1` cobre status/verify/publish/deploy de plugins, o promoter Core restringe overlays a `core/`, e `core/plugin_artifact_executor.py` não instala pacotes nem serviços. Até existir esse provisionador independente, a criação inicial do dispatcher, chaves públicas, unit e trust store requer operação administrativa de bootstrap fora do Gateway. Não se deve improvisar SCP, SSH/root genérico ou instalar o updater através da própria interface que ele pretende estabelecer.

O código `bootstrap_contract.py` é apenas um contrato de intenção/manifesto com `target_id` fixo. Não contém writer, verificador de assinatura do bootstrap, executor, política de autorização, auditoria operacional nem modo de deploy; os paths constantes servem como documentação da target map. Não é uma via executável nem autorização para provisionar.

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

O código em `deploy/host_lifecycle/` contém parser estrito, verifier de lease Ed25519, catálogo fechado, lock existente, ledger/outbox, dispatcher e adapter MCP 0.3.0. Não contém listener HTTP/mTLS, chamada ao Core Authorization, verificador mTLS do peer, revalidação Gateway, leitura de política, outbox sender ou unit systemd. Esses componentes têm de ser integrados e revistos antes de qualquer invocação operacional. A lease fake usada em alguns testes não é prova de integração de autorização.

O caminho de bootstrap e o `HostLifecycleCatalog` são atualmente objetos construídos por código confiável, não configuração mutável em runtime. Antes do uso, aprovações precisam de ser carregadas de uma fonte root-owned com assinatura/hash e revisão, não de request ou database editável pelo serviço.

## Testes locais da candidata

Os testes exercitam shape fechado, lease/issuer/audience/digest/expiração/replay, pins, idempotência, outbox sanitizada, erro incerto como `recovery_required`, referência de rollback sem mutação, lock sem criação de inode e chamadas tipadas do adapter MCP. Os testes locais em Windows não validam `flock`, ownership root, modos POSIX, systemd, boot/restart, gateway real, emissão de lease pelo Core, receipt no CT ou entrega de logs à Central. Não houve acesso ao CT, alteração, publicação ou instalação nesta preparação.

## Plano de integração

1. **Bootstrap owner**: DevOps define e revê o mecanismo administrativo independente, raiz de confiança, ownership/mode dos artefactos, backups, rollback e audit receipt; provisiona o primeiro dispatcher sem passar pela futura API lifecycle.
2. **Gateway**: adicionar um endpoint/worker de controlo DevOps separado do Application Gateway, sujeito à autenticação Superadmin/MFA existente, capability host-owned, dupla confirmação onde a política exigir, mTLS de peer, autorização resource/action/release específica e lease curta. Revalidar imediatamente antes de assinatura.
3. **Host transport**: listener mTLS restrito à rede de gestão; validar certificado cliente, tamanho/schema, rate limits e anti-replay antes de chamar `HostLifecycleService`. Nenhuma shell, subprocesso genérico, URL ou caminho no protocolo.
4. **Composition root**: carregar chaves públicas e catálogo com pins aprovados; ligar MCP adapter 0.3.0; passar lock/ledger fixos; nenhum request pode escolher adapter, path ou release sem catálogo.
5. **Lock inventory**: converter todos os publishers/instaladores concorrentes para o mesmo lock, ou documentar locks hierárquicos com ordem fixa; testar concorrência com dois processos e crash/timeout.
6. **Audit delivery**: publicar outbox para Central de Logs via mTLS, com event ID idempotente, retry/backoff, confirmação durável e métricas de backlog. O host local continua fonte de recuperação se a Central estiver indisponível.
7. **Validação antes do DEV**: suite Linux root + subprocessos; harness de Gateway/mTLS; receipt real em ambiente descartável; failure injection e rollback; análise do systemd unit; verificação de Core/Gateway/worker; revisão independente e autorização específica de instalação. Só então planejar um rollout DEV; esta missão não o autoriza.
8. **Expansão**: adicionar componentes apenas por adapter próprio, manifest e teste de rollback. Ex.: Core release, plugins ou serviços requerem actions específicas; não há adapter universal que traduza nomes em comandos.

## Decisão

Adotar o plano de controlo separado DevOps Gateway + dispatcher host-owned fixo, e manter bootstrap inicial fora do lifecycle. A candidata é um ponto de partida implementável, mas **não operacional**. Os bloqueios são bootstrap independente, gateway/transport efetivos, revalidação de autorização, inventário completo do lock, fonte autenticada do catálogo, outbox para Central e testes Linux host-owned. A instalação de MCP 0.3.0 continua fora do âmbito e não deve ocorrer nesta fase.
