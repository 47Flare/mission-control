# Estado da integração Core ↔ SSL Manager

**Data:** 2026-11-30
**Branch Core:** `feature/ssl-core-integration`, baseada em `bf1ca98`.
**Estado:** contratos read-only em implementação/revisão; nada publicado no DEV nesta branch.

## Fase 1 — Inventário e monitorização read-only

### Reutilizável no Core

- `core.plugin_storage` fornece SQLite privado por plugin, migrações transacionais e backup pelo host. Requer `port_key` aprovada para `ssl-manager` no catálogo privado.
- O scheduler oficial usa `periodic_tasks` do manifesto e handlers registados por `context.register_periodic_task`. A unidade worker encontra-se ativa no release DEV observado, mas a task SSL não está na composição.
- O Notification Dispatcher aceita políticas tipadas do manifesto e valida o serviço/grants no envio. É para alertas; não deve ser usado como bus Domain→Hosting.
- A relação canónica Domain→Hosting é `domain-watcher.domain.hosted_on`; Server→Hosting é `servers-manager.server.hosts_hosting`. `related(ref, relation)` percorre arestas de saída.

### Reader do Registry para worker — candidato nesta branch

Port key estável proposta: `core.worker_resource_reader`; versão proposta `WORKER_RESOURCE_READER_CONTRACT_VERSION=1.0.0`. A interface disponível à tarefa é `discover(resource_type)`, `get(resource_ref)`, `related(resource_ref, relation_type)`, `resource_changes(limit)` e `ack_resource_change(event_id)`. Não recebe `account_id`, permissão, serviço, endpoint, nome de domínio livre ou task ID como entrada.

O catálogo host-owned define scope por tarefa. Para o SSL Manager, o scope previsto é `monitor_inventory`, associação `ssl.hosting`, package capability `ssl-manager:inventory`, tipos `server`, `hosting`, `domain`, relações Server→Hosting e Domain→Hosting e limite duro por resultado. O Core deriva contas com conta ativa, associação SSL ativa e package entitlement `ssl-manager:inventory` ativo. Atlas confirmou que a capability é válida no modelo atual de packages e deve usar `resource_type="*"`; a allowlist de recursos do Registry restringe a leitura separadamente. `ssl-manager:view` fica reservado às sessões autenticadas da interface.

Na composição do processo worker, o Core envolve os callbacks autorizados e vincula o reader à tarefa e composição concretas; o plugin recebe apenas a vista scoped e não fornece validator. Cada chamada revalida Desired=Applied, plugin e tarefa, package entitlement, associação, conta, recurso, relação, serviço, provider e época. Auditoria exige HMAC e usa refs pseudonimizadas. O reader é somente leitura e não cria identidade `worker` sintética. Atlas reviu favoravelmente esta composição no commit `158a87e`; falta aprovação do catálogo DEV.

### DNS genérico — extensão aditiva candidata

O port existente `core.dns_resolver` passa a admitir A/AAAA/CAA além de CNAME/MX/TXT. A consulta de CAA herdada devolve o nome efetivo, nomes verificados e se a pesquisa atingiu o limite. Para DNSSEC, `secure` requer `trust_ad=True` host-owned para um resolver confiável, mais a flag AD; sem confiança explícita fica `indeterminate`, nunca `insecure` ou `bogus`. O provider não faz validação criptográfica local nem classifica CDN/proxy. A extensão não está publicada em DEV e requer revisão/testes host-side antes da aprovação.

O port genérico atual aceita hostname livre e não fica aprovado para o SSL Manager. Atlas exige um wrapper Core reutilizável que receba um `domain_ref`, resolva o recurso no contexto autorizado e derive o FQDN canónico no Core antes de chamar `core.dns_resolver`. DNSSEC sem evidência AD confiável permanece `indeterminate`. CDN/proxy também permanece `indeterminate` até existir uma fonte host-owned explícita e versionada; não inferir só por IP/CNAME. Este wrapper e classificação não entram na aprovação M2.5 do inventário.

### Capability Servers Manager — dependência externa

O contrato candidato `servers_manager.certificate_inventory.v1` é read-only. O agente Servers Manager preparou a projeção tipada em `feature/servers-manager-cert-inventory-provider` (`7852993`, base `f1cdf20`) e testes sintéticos. A API candidata recebe `server_ref`, refs de Domain autorizados e cursor/limite; a sonda de origem recebe `domain_ref` para o Core derivar SNI. A projeção devolve metadados sanitizados de Caddy/Certbot, fingerprint DER, validade, gestor/configuração ativa e estado parcial/indisponível, sem paths, comandos, chaves, saída bruta ou SANs de outras contas. Ainda não existe adapter remoto que leia a storage/configuração real do CT 47001, nem ligação ao SDK, catálogo ou CT.

## Fase 2 — Emissão e renovação operacional

- O branch agora contém um feed Core genérico candidato: `relate`/`unrelate`, atualização de metadata relacionada, revogação de recursos/providers e desaparecimento de servidores Core escrevem eventos sem metadata na transação do Registry. A subscrição vive no scope host-owned da tarefa; entrega ordenada, cursor persistente, ack contíguo/idempotente e filtro por contas com serviço/entitlement ativos. Cada cursor novo exige snapshot completo antes da entrega incremental. [RESOURCE_CHANGE_FEED_V2_PROPOSAL.md](RESOURCE_CHANGE_FEED_V2_PROPOSAL.md) documenta o contrato e limites. Atlas exige revisão do protocolo e testes antes de o considerar contrato aprovado. O Domain Watcher não implementou feed próprio.
- O Dispatcher é o canal oficial de notificações; os eventos SSL já são definidos no manifesto candidato, mas a política, port keys, serviço e composição ainda não estão aprovados para SSL Manager.
- Emissão/renovação necessita de capability operacional tipada do Servers Manager separada da leitura, entitlement/package caps próprios e uma task/identidade host-owned para operações. Nada nesta branch concede operações de escrita, emissão ou renovação.
- O laboratório ACME staging deve ser preparado em host isolado após revisão. O cenário de oito passos do pedido SSL continua por validar end-to-end.

### Candidate do feed M3 — retenção e resync

A proposta `RESOURCE_CHANGE_FEED_V2_PROPOSAL.md` define retenção de 30 dias, alvo de 1.000.000 de eventos (margem transitória máxima de 99), poda limitada a 5.000 por transação e uma watermark tombstone por conta. Atlas aceitou manter a tombstone mínima enquanto o Core suporta apenas disable soft; uma futura eliminação definitiva tem de invalidar subscriptions e remover a watermark no hook/transação oficial. A API candidate devolve `ResourceChangeBatch`; cursor novo, retenção perdida, cursor abandonado ou época de restauro alterada exigem `resync_required` e snapshot completo pelo Registry. `complete_resource_resync` é idempotente após audit failure. O runbook candidato `RESOURCE_REGISTRY_RESTORE_EPOCH_RUNBOOK_CANDIDATE.md` propõe rotação de `CORE_REGISTRY_RESTORE_EPOCH` antes de reativar o worker após restore parcial, mas precisa de integração no runbook oficial de backup/deploy e teste de restauro em laboratório. O feed continua fora da branch Core ativa e do catálogo. A reconciliação periódica M2.5 não depende deste feed.

Os testes sintéticos focados passaram (88 testes Core: worker reader, plugins/composição, scheduler, Registry e entitlements; inclui retenção/resync, audit failures, cursor expirado, restore epoch, migração e poda TTL + count-cap). A API candidate v2 é incompatível com o retorno sequencial anterior. O runbook de restore continua pendente de aceitação e validação pelo host. Não foi integrada à branch ativa, catálogo ou DEV.

## Pedido de composição host-owned para M2.5

Após revisão e aprovação, o catálogo DEV deverá aprovar separadamente para `ssl-manager`:

1. Distribuição/manifesto e permissões de interface `ssl-manager:view`, `ssl-manager:diagnose` e `ssl-manager:verify`.
2. Ports M2.5: `core.plugin_storage`, `core.worker_resource_reader` e `servers_manager.certificate_inventory.v1`. Não incluir `core.dns_resolver`, que aceita hostname livre. O wrapper `core.domain_dns_snapshot` por `domain_ref` é capability Core genérica separada, também candidate e fora da autorização M2.5.
3. `resource_read_types`: `server`, `hosting`, `domain`; `resource_read_relations`: as relações canónicas acima.
4. Scope worker da tarefa `monitor_inventory`, pacote `ssl-manager:inventory`, serviço `ssl.hosting`, somente leitura e limite aprovado.
5. Task periódica com intervalo/timeout compatíveis com o manifesto e estado Desired=Applied.

Scope candidato aceite tecnicamente pelo Atlas: task exata `monitor_inventory`; serviço `ssl.hosting` ativo; package capability `ssl-manager:inventory` (`resource_type="*"`); tipos Registry `server`, `hosting`, `domain`; relações `servers-manager.server.hosts_hosting` e `domain-watcher.domain.hosted_on`; máximo de 500 recursos descobertos e máximo 100 itens por página do provider. A primeira fase usa reconciliação completa periódica sem change feed, sem `core.events`/Dispatcher e sem grants de issue/renew. As permissions UI `ssl-manager:view`, `ssl-manager:diagnose` e `ssl-manager:verify` são declarativas sem concessão automática. A aprovação continua pendente de catálogo host-owned, provider real, revisão de isolamento/cursor e composição aplicada.

A observação TLS de origem é uma capability separada candidata `core.server_origin_tls_probe.v1`, disponível apenas em pedidos autenticados com `ssl-manager:diagnose`, nunca no worker. O Core resolve `domain_ref`, confirma Domain→Hosting→Server e binding do destino, e deriva SNI/endpoint. Limites propostos pelo Atlas: timeout 3 s, rate-limit servidor/domínio, concorrência unitária, auditoria sanitizada, sem payload HTTP, redirects, DNS/CDN probes ou destino fornecido pelo consumidor. Se o host não separar a capability da porta de inventário, a sonda fica ausente.

## Estado operacional e sincronização

O último estado reportado pelo Atlas durante esta revisão é o release `atlas-mcp-m2-core-e890fe3`, com oito plugins ativos e saudáveis. O branch `feature/ssl-core-integration` diverge desse release e contém alterações mais amplas; os commits são apenas fonte para integração seletiva, nunca um release substituto. A confirmação operacional do release e da composição SSL ainda depende do procedimento host-owned. Não foram alterados servidores, certificados, DNS, serviços ou catálogo nesta missão.

O `git push origin feature/ssl-core-integration` foi repetido e voltou a falhar no Git Credential Helper (`NtCreateDirectoryObject ... 0xC0000022`), seguido de ausência de autenticação HTTPS. Pela integração GitHub autenticada, a branch remota foi avançada sem force para `492b665d03f75e7d89603970526a502259200735`; a tree remota recebeu o candidate M3 v2, fix da poda, runbook restore e os testes/documentação atuais. A história local coerente continua intacta e diverge da história agregada criada pelo connector; não houve merge ou deploy.

Atlas preparou a branch de revisão `atlas/ssl-active-integration` diretamente sobre a release `e890fe3`, com o reader seletivo e auditoria obrigatória, sem feed M3 nem extensão DNS. No commit `350ed6e`, a bateria focada foi validada independentemente: 76 testes passaram; diff-check passou. A branch não foi publicada no DEV e o catálogo não foi ativado. A ausência do provider real continua a bloquear M2.5.

Validação local atual desta branch: 88 testes focados (worker reader/feed, composição/plugins, scheduler, Resource Registry e Service Entitlements), `py_compile` e `git diff --check` passaram. DNS foi validado separadamente no branch Atlas (`df072c8`): 96 testes focados passaram, mas não houve consulta DNS real nem publicação. Estes resultados não provam integração operacional do SSL Manager em DEV.

