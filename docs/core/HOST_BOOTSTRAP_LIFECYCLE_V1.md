# Host Bootstrap & Lifecycle — arquitetura candidata v1

**Estado em 2026-12-05:** baseline anterior CI Linux #25 passou 250/250 sem skips. Este checkout acrescenta catálogo rollback-only/live-check para M2 e recuperação sem journal que verifica o predecessor instalado; os novos testes locais passaram, mas ainda aguardam CI Linux. CT100 demonstrou ciclo E2E e reboot apenas com rollback para baseline vazio. Não existe ainda ensaio M3→M2 em CT descartável; CT 47000 continua sem alterações. O relatório do preflight DEV está em [HOST_BOOTSTRAP_DEV_PREFLIGHT_2026-12-05.md](HOST_BOOTSTRAP_DEV_PREFLIGHT_2026-12-05.md).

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

O contrato implementado é um inode preexistente `/run/lock/47flare-plugin-deploy.lock`, `root:flarecore`, modo `0640`. Core abre-o read-only e usa `flock`; writers root também podem abrir read-only para `flock`. A criação/migração inicial está limitada à invocação administrativa e preserva o inode ao migrar o contrato legado `root:root 0600`. Operações normais falham fechadamente se inode, owner, grupo ou modo não coincidirem. O inventário abaixo reflete os callsites revistos na branch; testes Linux usam um inode temporário partilhado e não atestam o inode de um host.

| Writer/operação | Lock observado | Relação com Host Lifecycle |
|---|---|---|
| Host Lifecycle bootstrap/install/recover | Global exclusivo; depois adapter/targets fixos | O bootstrap administrativo provisiona ou migra o inode. Lifecycle recusa criar o lock. |
| Core plugin admin/composição | Global partilhado; depois lock de operação por instância exclusivo | Bloqueia lifecycle exclusivo sem serializar ações Core independentes entre si. |
| Core plugin artifact executor | Global partilhado; depois lock por plugin exclusivo | O worker e o dispatcher não podem atravessar uma instalação exclusiva. |
| Core worker/composition e callbacks | Global partilhado; depois locks de composição/operação | Mantém a ordem global→instância e falha/reagenda se o lock está ocupado. |
| Assistant action policy config | Global exclusivo; depois lock de configuração | Serializa alterações de policy com todos os deploys. |
| Standalone plugin deploy | Global exclusivo; depois locks/estado do executor | Não deve manter o lock global enquanto espera por uma operação que o volte a adquirir. |
| MCP runtime install/rollback/verify | Global exclusivo para mutação; partilhado para verify; lock aberto é passado ao adapter | O adapter não reabre o mesmo flock. |
| Caddy route update | Global exclusivo; depois `/run/lock/47flare-mcp-caddy.lock` | Ordem fixa global→Caddy. Escritas Caddy sem este entrypoint ficam fora do inventário e devem ser tratadas como writers não coordenados. |
| Core release promoter | Global exclusivo; depois lock/backup local do promoter | `publish`, rollback e helper lifecycle usam o mesmo inode. O wrapper só segura o lock externo no self-update do promoter, que não reacquire o lock. |
| Provisionamento administrativo do lock/trust | Global exclusivo no lock; trust store criado sem replace | Uma única invocação root provisiona o trust e o lock; ações de runtime não criam nem substituem estes ficheiros. |

Todos os componentes que participam usam a ordem global→lock local. Locks locais continuam necessários para serializar a mesma entidade; não substituem o global. O teste Linux prova conflito entre dispatchers, Core e promoter sobre o mesmo inode temporário. Escritas externas ao código inventariado (por exemplo alterações manuais de unit ou Caddy) não são coordenadas e exigem janela administrativa sem writers concorrentes.

### Bootstrap inicial independente

O bootstrap **não é uma ação do lifecycle dispatcher**. O serviço não instala nem substitui o verificador que confia nele. A invocação independente é `sudo /usr/bin/python3 -m deploy.host_lifecycle.admin_cli provision-trust`, seguida de `bootstrap <manifest-id> <approval-reference> <32-hex-request-id>` ou `recover <32-hex-request-id>`. O módulo só pode ser carregado de um snapshot de código imutável, root-owned e read-only, cujo commit/artefactos CI o administrador conferiu fora de banda; não o executar de um checkout mutável ou diretório controlado por utilizador. Se não existir esse snapshot verificado, a primeira operação não está pronta para executar. Cada invocação exige root e terminal local; aceita IDs, nunca caminhos, URLs, comandos ou nomes de serviço. A opção `provision-trust` pede chaves públicas Ed25519 de manifesto e aprovação em prompts separados, mostra fingerprints SHA-256 e exige reintrodução de fingerprints recebidos por canal independente. As duas funções têm IDs e bytes de chave diferentes. Trust é escrito uma vez em `/etc/47flare/host-lifecycle/bootstrap-trust.json`, `root:root 0600`, sem replace. O CLI também cria um audit JSONL root-only com ações/estados/reason codes; não inclui chaves nem artefactos.

O `bootstrap` só aceita manifesto assinado e pacote nos diretórios fixos root-only, aprovação Ed25519 separada vinculada ao manifesto, commit, target hashes e request ID, com validade máxima de 15 minutos. Os três destinos são fixos e têm de estar ausentes; atualizações pertencem ao lifecycle. O executor tira snapshot root-only, regista cada target antes de escrever, troca ficheiros atomicamente, valida hash/owner/mode, chama apenas os comandos systemd fixos, e preserva backup quando ocorre falha. Recuperação automática incompleta fica `recovery_required`; `recover` repete idempotentemente usando o mesmo backup e lock. `archive_hash_attested` permanece `false`.

O approval JSON tem schema fechado (`schema`, `approval_id`, `approval_key_id`, `manifest_id`, `source_commit`, `request_id`, `target_sha256`, `issued_at`, `expires_at`, `nonce`, `signature`). A assinatura Ed25519 cobre `b"47flare-host-bootstrap-approval-v1\n"` seguido do JSON ASCII canónico, com chaves ordenadas e sem whitespace, excluindo o campo `signature`. O verifier exige validade máxima de 900 segundos e igualdade exata dos hashes do manifesto. A chave privada de aprovação permanece num signer administrativo separado; não existe endpoint para emitir approvals. O approval está vinculado a um request ID aleatório, e repetição depois de uma falha deve usar `recover` com o mesmo ID, nunca repetir `bootstrap`.

Trust e lock são provisionados administrativamente antes da primeira instalação e sem depender do Gateway/Host Lifecycle. A criação de pastas não concede acesso: package, manifesto e aprovação têm de ser entregues por canal administrativo autenticado, verificados por hash antes da invocação e instalados em diretórios fixos root-only. A chave privada de aprovação permanece fora do host. Este CLI é uma implementação candidata testada em runner Linux efémero; a invocação ainda exige revisão operacional e provisionamento administrativo explícito. Não usar SSH/root genérico, shell remoto ou o próprio Gateway para bootstrap.

### Procedimento operacional e recuperação manual

1. Um administrador valida o commit exato do snapshot imutável, a CI Linux verde, o artefacto aprovado e fingerprints das duas chaves por um canal independente. Não executar a partir do checkout de desenvolvimento.
2. Em terminal local root, executar `provision-trust` uma vez e confirmar ambos os fingerprints. A operação cria/migra o inode global mantendo o mesmo inode; se estiver ocupado, não força nem recria o lock. Trust existente nunca é substituído.
3. O responsável de release coloca manifesto, aprovação assinada e ficheiros de destino nos diretórios fixos com owner root, modo `0600` para ficheiros e `0700` para diretórios. O CLI não aceita upload, caminho, URL nem comando.
4. Gerar request ID aleatório de 32 dígitos hexadecimais, guardar o ID no registo administrativo e invocar `bootstrap host-bootstrap-v1-2026-12 <approval-reference> <request-id>`. Conferir o estado e o backup ID no resultado e evento de auditoria. O serviço não é declarado pronto até `succeeded` e `is-active` confirmados.
5. Se o processo for interrompido ou falhar com `host_bootstrap_recovery_required`, não iniciar outro bootstrap nem apagar o backup. Invocar `recover <request-id>` com o mesmo snapshot verificado. A recuperação bloqueia no mesmo lock, pára o candidato se o arranque foi solicitado, compara bytes atuais com o baseline ou os hashes aprovados da operação, restaura apenas bytes reconhecidos, atualiza systemd e verifica o estado. Pode ser repetida após corrigir a causa; só reporta `recovered` depois de conferir os targets.
6. Se a recuperação automática continuar indisponível, manter o serviço Lifecycle parado e preservar `/var/backups/47flare-host-bootstrap/<request-id>`. Um administrador OS adquire o lock global exclusivo sem substituir o inode, confirma `recovery.json`, owner/mode/hash de cada target e os `.bak`, e só restaura targets quando os bytes coincidem com o candidato desta operação. Como o bootstrap inicial exige os três targets ausentes, o baseline esperado é ausência; ficheiros diferentes do hash candidato não devem ser apagados ou sobrescritos. Se houver divergência, parar e escalar para revisão de segurança. Após restaurar o estado de ausência, executar `systemctl daemon-reload` e verificar que `47flare-host-lifecycle.service` permanece parado; conservar backup/auditoria até um responsável fechar o incidente.

O operador não deve executar comandos genéricos recebidos da API, nem remover `.lock`, backup ou `recovery.json` para “desbloquear” uma operação. A recuperação manual é uma exceção administrativa local, com lock global e comparação de hashes antes de qualquer escrita.

Se uma falha ocorrer durante a preparação do backup antes de existir `recovery.json`, nenhum target foi tocado: a ordem exige estado `prepared` antes da primeira escrita. Preservar a pasta parcial, verificar que os três targets continuam ausentes e pedir ao administrador OS para fechar essa preparação incompleta antes de emitir um novo request ID. Não reutilizar o ID nem apagar uma pasta sem essa verificação.

## MCP Runtime 0.3.0 — primeiro adapter

**Atualização 2026-12-05:** a CI #25 inclui recuperação Linux temporária para uma release anterior existente. O código candidato agora inclui `mcp-bde35ee` como alvo rollback-only/verify-only, com pins do live M2 observados no preflight. A verificação M2 é deliberadamente um live check sem receipt: confirma lock/wheelhouse, wheel + conteúdo instalado, RECORD, fonte, unit efetiva e estado ativo, e mantém `archive_hash_attested=false`. A integração ainda não passou o Linux runner desta alteração; não houve a sequência CT M2→M3→M2 nem instalação DEV.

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

O código em `deploy/host_lifecycle/` contém parser estrito, verifier de lease Ed25519, catálogo fechado MCP 0.3.0, lock existente, ledger/outbox, dispatcher, listener mTLS Gateway separado, listener mTLS host, Core revalidation/audit callbacks e adapter MCP 0.3.0. `core/host_lifecycle_gateway.py` compõe a autorização Superadmin/CSRF, assinatura de lease e listener mTLS de controlo Core; `core/standalone.py` monta a rota opcional e comando isolado do callback. O teste `test_mtls_e2e.py` usa a autenticação local Core real e certificados efémeros para atravessar Core→Gateway→Host e entregar/repetir audit outbox sem duplicar. A branch agora inclui o executor/CLI de bootstrap independente; a CI Linux deve testar ownership real e a recuperação em diretórios temporários. Ainda não há unit/processo Gateway ou Host instalada, composição host root-owned nem configuração assinada do catálogo em operação; a integração continua candidata, não operacional.

O `HostLifecycleCatalog` permanece código confiável, não configuração mutável em runtime. O verificador administrativo agora lê aprovações de ficheiros root-owned no diretório fixo e valida a assinatura Ed25519, o prazo, o nonce, o request ID, o commit e os hashes do manifesto; não aceita aprovações de requests nem de uma base de dados editável pelo serviço.

## Testes locais da candidata

Os testes exercitam shape fechado, lease/issuer/audience/digest/expiração/replay, pins, idempotência, outbox sanitizada, recuperação parcial, recusa de argumentos livres, assinatura/aprovação administrativa, provisionamento/migração/falhas do lock e conflito do mesmo inode com Core, Caddy, MCP e promoter, mTLS entre os serviços, autorização Core local e entrega idempotente de auditoria. CI Linux #25 passou 250/250 sem skips e incluiu suites POSIX/root e a transação em `TemporaryDirectory` root-owned com `systemctl` simulado. O teste de recuperação restaura uma release anterior existente após falha do receipt; não prova systemd ou trust store do CT. O CT100 anterior demonstrou reboot, mas rollback apenas para baseline vazio. O preflight atual leu CT 47000 somente por comandos read-only; não houve alteração nem instalação.

## Plano de integração

1. **Bootstrap owner**: rever e aprovar o CLI independente, o snapshot imutável que o carrega, a raiz de confiança e o material assinado; um administrador provisiona trust e lock fora da futura API lifecycle antes de qualquer invocação do dispatcher.
2. **Gateway**: compor como serviço separado do Application Gateway e executá-lo com identidade sem root; configuração fixa de peers/hosts/certificados, capability por ação, autorização Core e confirmação onde a policy exigir.
3. **Host transport**: provisionar listener mTLS separado na rede de gestão. A execução do dispatcher precisa de acesso privilegiado limitado, pelo que o bootstrap deve definir serviço root-owned isolado e adapters fixos antes de o iniciar. Validar certificado cliente, tamanho/schema, rate limits e anti-replay.
4. **Composition root**: carregar configuração/catálogo privados e pins aprovados; ligar MCP adapter 0.3.0; passar lock/ledger fixos; nenhum request escolhe adapter, path ou release.
5. **Lock inventory**: a branch integra Core, worker, Caddy, MCP e promoter no inode comum com ordem global→local; executar o root CI de concorrência e, numa fase operacional autorizada, confirmar owner/mode do inode real.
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
| Lock global | Integrado; CI Linux #25 passou | Dispatcher e writers inventariados usam ordem global→local. No CT o inode é `root:root 0600`, enquanto a candidata requer `root:flarecore 0640`; migração in-place ainda não executada. |
| Auditoria/outbox | E2E local demonstrado | Outbox durável no host, envio mTLS, sink Core transacional/idempotente e replay testado. Falta scheduler/monitor de retry permanente e confirmação no sistema Logs em execução. |
| Bootstrap inicial independente | Implementado como candidato; Linux CI passou | `admin_cli` separado, trust/approval Ed25519 distintas, CLI root+TTY, audit local, lock migration/failure recovery e recuperação idempotente. Ainda requer aprovação e provisionamento administrativo antes de qualquer host. |
| Linux e host lifecycle | Suites candidatas validadas em runner efémero | CI #25 no commit indicado no topo passou 250/250 sem skips. Isto não valida a composição, trust store, systemd ou lock real de qualquer host. |
| MCP 0.3.0 em CT 47000 | Preflight read-only concluído | MCP 0.2.0 continua ativo; helper e serviços Host Lifecycle ausentes/inativos. Nenhuma escrita, instalação, configuração ou ativação foi efetuada. Ver relatório de preflight. |

Próximos gates: passar a CI Linux para o target M2 rollback-only e recuperação sem journal; demonstrar install M3→verify→rollback M2→verify e falha de instalação M3→recuperação M2 em CT descartável; fechar o pacote bootstrap DEV após aprovação administrativa das chaves/certificados/env; migrar o lock global preservando o inode; depois executar a operação apenas após novo preflight e autorização de instalação aplicável. A CI apenas testa em diretórios temporários e não autoriza instalação no CT/DEV. Não ativar policies nem tocar em recursos de clientes.
