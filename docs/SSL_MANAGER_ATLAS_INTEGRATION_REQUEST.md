# SSL Manager — proposta de integração Atlas

**Estado:** proposta técnica para revisão Atlas; ainda não é um contrato Core nem uma autorização de operação.

## Versões e compatibilidade

- Plugin Contract 1.0 / Core API 1.1.0.
- Distribution proposta: `47flare-ssl-manager` 0.1.0, entry point `ssl-manager`.
- Resource Registry v1 só será usado depois de aprovada a relação do certificado a serviço e scopes. Descoberta órfã não tem owner e não deve ser registada como recurso associado a uma conta.
- Não declarar dependência hard do Domain Watcher ou Servers Manager: eventos e capacidades são portas opcionais fornecidas pelo host; sem elas o plugin fica em modo inventário/diagnóstico.

## Reserva e composição do plugin

Solicita-se ao Atlas:

1. Reservar `ssl-manager` no catálogo privado do host, `47flare-ssl-manager`, módulo `ssl_manager` e `ssl_manager/manifest.json`.
2. Para M2.5, reconhecer somente as permissões declarativas `ssl-manager:view`, `ssl-manager:diagnose` e `ssl-manager:verify`, sem concessão por omissão. Grants de emissão/renovação/admin/global pertencem a fases futuras e não estão no manifesto atual.
3. Para M2.5, derivar o scope pelo serviço ativo `ssl.hosting` e package capability `ssl-manager:inventory` no contexto worker aprovado. A vista `core.service_entitlements` de pedido autenticado não constitui autorização de worker. Entitlements e grants de emissão/renovação ficam para fase futura.
4. Não ativar a distribuição até revisão de wheel, allowlist de source e atribuição de `port_keys`/Registry scopes pelo composition root.

## Porta de recurso/conta

O worker requer `core.account_context` (ou contrato successor): `resolve_active_domain(domain_ref)`, `resolve_active_hosting(domain_ref)`, `resolve_authorized_server(hosting_ref)`. Cada resolução deve derivar owner/membership do Core, confirmar serviço e entitlement ativos e devolver referências opacas, não credenciais/endpoints arbitrários. Não devolver conta indicada pelo payload do evento como autoritativa.

Para leitura síncrona pelo cliente, `context.resources` deve autorizar relação Domain → Hosting → Server e filtrar pela conta selecionada. A leitura de uma relação não autoriza execução no servidor. Pergunta ao Atlas: qual provider fornece domain e hosting atualmente e quem pode declarar a relação?

## Eventos e consumo durável

Evento mínimo sugerido `domain.hosting_attached` (e `domain.hosting_changed`, `domain.removed`, `hosting.suspended`) com campos:

```json
{"event_id":"opaque","domain_ref":"opaque","hosting_ref":"opaque","revision":3}
```

Sem `account_id` autoritativo, tokens, credenciais, endereço de servidor ou dados pessoais. Requer consumer durável com ack só após persistência idempotente, replay, backoff, dead-letter sanitizada e deduplicação por `event_id`. Eventos só iniciam a resolução; serviço/conta/entitlement/servidor são revalidados antes de enfileirar e novamente antes do efeito.

## Snapshot DNS host-owned necessário

A verificação com Domain Watcher confirmou que o seu resolver privado não é uma porta reutilizável: executa A/AAAA e TXT internamente, não expõe CAA, validação DNSSEC ou classificação CDN/proxy. A porta opcional atual `core.dns_resolver` também é insuficiente: cobre MX/TXT/CNAME, sem A/AAAA/CAA ou resultado DNSSEC. O SSL Manager não deve chamar os módulos privados do Domain Watcher nem criar um resolver concorrente permanente.

Propõe-se uma capability Core host-owned, read-only, que devolva por nome/tipo a resposta limitada e TTL, chain CNAME, CAA efetivo (considerando herança) e estado DNSSEC explícito (`secure`, `insecure`, `bogus`, `indeterminate`, `unsupported`). A classificação CDN/proxy deve vir com fonte/evidência e confiança; um IP ou CNAME isolado não confirma proxy. O host controla timeout, limites de nomes/tipos, cache/batch e auditoria. A porta não altera DNS. Até existir, `AuthorizedDnsProvider` do plugin falha fechado sem ativação; resultados `AD=false` sem estado qualificado não geram diagnóstico DNSSEC inválido.

## Worker e storage

O Notification Dispatcher e o worker de plugins existem no DEV, mas M2.5 não pede nem injeta `core.events` e não publica notificações. A extensão de storage privado e scheduler requer aprovação host-owned e confirmação da composição aplicada. Para M2.5, o worker deve:

- executar separado do processo Web, com heartbeat, timeout, claim atómico e recuperação de lease;
- chamar apenas `monitor_inventory` com package capability `ssl-manager:inventory`, serviço `ssl.hosting` ativo e scope Registry aprovado;
- suportar lock por conjunto canónico de nomes e operation idempotency key;
- jamais executar script/argumento vindo do evento ou browser;
- auditar reconciliação e resultado sanitizado, sem secrets nem output bruto;
- passar lista fechada de argumentos ao adaptador Servers Manager e limitar duração, saída e número de nomes.

O `OperationQueue` do package é apenas prova de semântica SQLite local e não deve ser montado como worker host.

### Identidade de worker e entitlements

O `core.service_entitlements.limits_for_service(...)` publicado é uma vista de pedido autenticado e não é autoridade do worker. Para M2.5, o Core deriva contas pelo serviço ativo `ssl.hosting` e valida a package capability `ssl-manager:inventory` (`resource_type="*"`); não aceita conta fornecida pelo plugin. A task usa reader task/composition-bound e revalida serviço, entitlement, refs e scopes antes das chamadas. A única task é `monitor_inventory`, sem feed nesta fase; sem reader, storage e reconciler host-approved, falha fechada.

## M3 — operação Servers Manager futura, fora da M2.5

As operações de emissão/renovação/verify não integram o scope atualmente revisto. Para uma fase futura, pode ser proposta uma capability separada, com grants e entitlements próprios:

- `certificate_operation(server_ref, action="issue"|"renew"|"verify", manager_id=..., names=..., lineage_ref=..., operation_id=..., staging=True)` → operação tipada e auditoria.

Não pode aceitar comandos shell/caminhos do plugin/browser. O executor do servidor deve usar identidade least-privilege e expor modo read-only separado das ações. O plugin nunca recebe ficheiros `.key`, password, private key, Caddy admin API pública, nem configuração completa a reescrever.

## Eventos e notificações — fora da M2.5

M2.5 conserva no manifesto a declaração candidate de `events`/`notification_events` para a evolução M3, mas não injeta `core.events` nem emite notificações nesta fase. A declaração não é autorização de catálogo nem grant; eventuais alertas/notificações exigem revisão própria do Atlas numa fase posterior.

## Cenários de aceitação do host

1. Domain criado sem hosting: persiste elegibilidade `awaiting_hosting`, zero chamadas a Servers Manager/ACME.
2. Evento repetido e simultâneo: uma operação por chave e por domínio/SAN set; reprocessamento não duplica ACME.
3. Revogação/hosting suspenso entre evento e claim: worker falha fechado sem executar.
4. Account A tenta ler ID de certificado B: Core e plugin devolvem não encontrado/negado; teste após revogação também falha.
5. Output do adaptador com segredo/chave: provider rejeita/redige antes de persistir ou auditar.
6. Evento malicioso com hostname/caminho/command: payload rejeitado; nenhum subprocesso arbitrário.
7. CDN Cloudflare válida e origem expirada: estados públicos e origem aparecem separados.
8. Renovação nativa já ativa em Caddy ou Certbot: o manager acompanha, não força renovação normal, não escreve configs e deteta gestor conflituante.
9. Worker reinicia depois de claim: lease recuperada com idempotência e sem corrida com operação ativa.
10. Notificação repetida: um incidente atualizado, severidade agravada, resolução ligada ao mesmo alerta.

## Separação operacional M2.5 / M3

### M2.5 — inventário read-only

M2.5 não invoca operações de emissão/renovação. Requer apenas `core.plugin_storage`, scheduler read-only, `context.resources` com scopes de leitura aprovados e a capability de inventário do Servers Manager. O worker reader é um bloqueio M2.5, não uma dependência M3. A origem e a borda pública são observações independentes. Cada SAN é associado individualmente a um recurso Domain/Hosting/Server autorizado pelo Core; o hostname nunca é prova de conta. Um SAN sem relação aprovada permanece não associado. A capability filtra nomes pela interseção de Domains autorizados para impedir fuga cross-tenant em hosts partilhados; origin probe recebe `domain_ref` e o Core deriva SNI.

O Atlas confirmou que a relação canónica disponível é `servers-manager.server.hosts_hosting` (Server → Hosting) e `related()` só percorre arestas de saída. O lookup cliente terá de listar Servers autorizados da conta e confirmar Hosting por esta relação, ou pedir endpoint inverso host-owned ao Core. `ssl-manager:view` deve estar autorizado nos endpoints Server e Hosting; `servers:view`/`hosting:view` não substituem essa permission. Superadmin resolve conta via `core.account_context` + `admin:accounts:view`. Não inventar `Hosting → Server` no plugin.

### M3 — emissão automática

M3 acrescenta feed durável Domain/Hosting, contexto de worker e entitlement, diagnóstico antes da ação, operação tipada do gestor nativo com ACME staging no laboratório, Dispatcher oficial, retry/reconciliação e resolução do alerta quando o certificado esperado for confirmado como servido. Um gestor nativo já responsável (Caddy ou Certbot) não recebe uma segunda emissão/renovação concorrente. M3 não é condição de ativação de M2.5.

## Plano de defaults de planos (proposta, não alteração)

| Plano | Entitlements SSL propostos |
| --- | --- |
| 47Flare Managed — A v2 | `ssl.included`, `ssl.issue`, `ssl.renew`, `ssl.verify`, `ssl.diagnostics`, `ssl.history` |
| Managed Private — C v2 | Tudo do A + `ssl.origin_inventory`; operações manuais continuam grant/entitlement explícito por hosting |

Nenhum entitlement concede `ssl.inventory.global`, administração global nem acesso a outro tenant. Alterar defaults requer aprovação do Atlas e publicação pelo Core, fora deste package.

## Estado da proposta

O manifesto passa atualmente o parser real do Core em `feature/atlas-service-entitlements`; isso prova a sintaxe, não reserva de ID nem aprovação de distribuição. Até revisão Atlas/port approval e confirmação da composição aplicada, não há automatização de domínio, execução remota, alterações DNS, ACME, notificação ou publicação DEV. A interface/backend atuais devem negar essas ações em vez de simular sucesso.

## Constatações M2 — 2026-11-29

- A documentação DEV da branch `feature/atlas-service-entitlements` (`7eda848`) confirma `core.plugin_storage`, `core.events` e `core.service_entitlements`; o worker comum e Notification Dispatcher têm releases DEV registadas (`atlas-plugin-worker-composition-c5f0bfc` e `atlas-notification-dispatcher-00eeb25`). Para a distribuição SSL Manager, o host ainda tem de aprovar cada `port_key`, fonte e política declarativa.
- Port keys mínimas propostas para a distribuição: `core.plugin_storage` e `core.events`. `context.resources` exige `resource_read_types`/`resource_read_relations` aprovados no host. A capability de operações Servers Manager é uma nova chave host-owned ainda sem nome/versão oficial, e não deve ser ativada até o contrato ser revisto. `core.service_entitlements` não substitui identidade worker.
- A API oficial para publicar notificações de tarefas é `context.events.emit(event_type, payload, idempotency_key)`. No worker, o payload inclui `account_id`; o Core valida conta ativa e resolve/valida a associação através do `service_key` da política. O SSL Manager não escolhe destinatários nem escreve na outbox do Core.
- Não há feed/subscrição genérica de eventos entre plugins. O Domain Watcher (`feature/domain-watcher`, `d2c45a1` segundo a resposta do agente) publica incidentes de monitorização para o dispatcher, mas não eventos de associação/alteração de alojamento consumíveis pelo SSL Manager. Declara a relação Registry Domain → Hosting; a relação não é um change feed. Para já, a alternativa funcional é uma tarefa de reconciliação própria que consulte relações autorizadas pelo Registry e persista cursor/estado apenas na storage privada do SSL Manager.
- O Servers Manager confirma que ainda não tem executor de ligações. A menor integração necessária é uma capability host-owned com descoberta Caddy/Certbot tipada, allowlisted, auditada e read-only separada de qualquer ação; sem comandos ou caminhos arbitrários e sem devolver credenciais, chaves, caminhos ou saída bruta.
- Leitura read-only pelo atalho documentado ao CT 47001: Caddy `active`; `certbot.timer`/`certbot.service` inativos e executável Certbot ausente. Uma consulta sanitizada à API admin local do Caddy encontrou uma política TLS com 38 nomes automatizados, incluindo `47flare.com` e `core.47flare.com`. A comparação TLS pública/origem confirmou o mesmo certificado servido para ambos. Estes resultados de diagnóstico pontual não são uma capability do plugin nem incluem storage, lineages, chaves ou configuração em disco; mantém-se necessário um provider host-owned tipado e auditado do Servers Manager.
- A sonda pública e o handshake TLS read-only no endereço de origem Caddy foram comparados para `47flare.com` e `core.47flare.com`: o fingerprint servido coincidiu em cada par e ambos validaram para o hostname. Isto confirma observação pontual de público/origem, não inventário persistente ou integração do plugin.
- M2.4 tem 53 testes, incluindo shell Mission Control, isolamento, DNSSEC qualificado, snapshot Caddy real, adapters e percurso sintético de oito passos. O teste continua sem ACME, Caddy, DNS público ou serviço DEV real.

### Atualização 2026-11-30

- O snapshot anterior era `atlas-pending-permissions-readonly-fba5068`. Atlas comunicou agora como release DEV atual `atlas-mcp-m2-core-e890fe3`, com 8 plugins ativos/saudáveis. A branch Core SSL diverge desta linha e só pode ser integrada seletivamente; não presumir que os commits locais nem os contratos candidate estejam publicados. O estado de aprovação SSL no catálogo/PluginDistributionSpec continua por confirmar para esta release; não há self-service documentado nem o plugin altera a allowlist.
- Scheduler e worker comuns estão ativos e aceitam tasks declaradas/registadas, mas não há identidade/contexto `ssl-manager-inventory-worker` aprovado. O Dispatcher/N01 processa notification events; não existe consumer durável Domain→Hosting nem feed genérico.
- O Domain Watcher confirmou que não existe feed genérico de eventos de associação Domain→Hosting. O resolver interno não é uma porta partilhada e não cobre CAA/DNSSEC/CDN; a porta `core.dns_resolver` publicada também não cobre A/AAAA/CAA ou validação DNSSEC. Foi proposta capability DNS genérica host-owned no documento abaixo.
- O DNS público observado em 29-11 mostrou A no apex, CNAME de `core` para o apex e nenhuma resposta AAAA/CAA; os validadores consultados devolveram AD=false embora tenha sido observado DS para o apex. O estado fica inconclusivo/anomalia a confirmar por provider autorizado, sem alteração DNS.
- A leitura sanitizada à API admin local encontrou 38 sujeitos em policy Caddy. Uma leitura limitada ao storage padrão Caddy abriu apenas `.crt` e encontrou 34 ficheiros/34 fingerprints distintos dentro da janela de validade; 34 nomes configurados têm correspondência, 4 não, nenhum SAN observado é multi-nome/wildcard e não há certificado armazenado órfão relativamente à policy atual. Cadeia não foi validada para os 34; certificados inline/paths externos não foram enumerados. Certbot não existe no CT 47001. Este resultado confirma que nome configurado e objeto certificado são entidades separadas.
- Foram definidos requisitos M2.5 read-only e M3 emissão separada. A deteção de Caddy/Certbot e certificado servido no CT ainda requer capability host-owned; o certificado público/origem observado não substitui essa entrega.
- Wheel M2.4 instalada e validada: SHA-256 `0f6e2e943d9a7632e15dc9152c381523e45b77e1fb52428dcee6bc4efa1bfb6c`; 53 testes e `pip check` passam.
- O commit local que preserva o package M2 e respetivos docs/testes é `b0920d6` (`feat(ssl-manager): establish read-only inventory foundation`); M2.5 contracts e testes de observação por servidor seguem no commit seguinte.
- A revisão Atlas sobre a proposta M2.5 confirma a direção, mas não aceita os nomes/shape como contratos oficiais. Foi solicitado ajustar o worker à port key `core.worker_resource_reader`/`WORKER_RESOURCE_READER_V1`, capability object preso à task, entitlement account-level além do serviço ativo, revalidação de composição/época/provider, auditoria pseudonimizada e isolamento de nomes SAN/config partilhados. `probe_origin` deve receber `domain_ref`; DNS genérico fica fora da aprovação M2.5. Os contratos locais foram atualizados; aguardam implementação/review Servers Manager/Core.
- Correção no repository: inventários de gestor agora têm identidade por servidor mesmo quando fingerprint/gestor são iguais, preservando inventários partilhados sem last-writer overwrite; observações de origem podem continuar deduplicadas pela identidade do certificado e isoladas por server/SNI. 64 testes passaram e wheel instalada em venv passou `pip check` e 64 testes. SHA-256 atual da wheel: `0e584205b836f4107ef718fae3ab12eb388136d8352ad5dd8a1f3b06cf0d2dbc`.
- Referência Core atual para revisão do worker: branch local `feature/ssl-core-integration`, HEAD `158a87e`. Este commit corrige a composição para o PluginManager receber o provider `.for_plugin()` e injetar apenas a vista scoped; inclui teste de composição real do PluginManager. Foram reportados 62 testes Core focados aprovados. As alterações continuam em revisão pelo Atlas; não foram integradas nem publicadas em DEV. O reader depende da capability `ssl-manager:inventory` (`resource_type="*"`), serviço `ssl.hosting` ativo, scopes/types/relations aprovados pelo host e revalidação task/composition-bound. Esta referência não substitui a aprovação do catálogo nem a capability read-only do provider Servers Manager, que continua pendente.
- Atualização Core posterior: HEAD local `a27bf64` acrescenta um feed candidate de recursos com eventos `core.resource.updated` além de attach/detach/revoke, bootstrap de cursor antes do scan e 70 testes reportados. O feed continua candidate/local e sujeito à revisão Atlas; a política de retenção da outbox permanece por decidir, pelo que não se assume garantia de replay/retention operacional. Não está integrado nem publicado.
- Atualização Servers Manager: commit candidate `612ff72e0ac882af7eeff19e16c2421854c4b6ad` atualiza `docs/schemas/servers-manager-certificate-source-v1.schema.json`. O envelope distingue request, página do agente, projeção pública e erro; inclui `package_capability/resource_scope`, exemplos com schema/value, mapeia `manager_errors` para `errors` e não transporta DER/PEM no DTO. Port key candidate `servers_manager.certificate_inventory.v1`; ainda não há source adapter remoto nem canal autorizado ao CT, portanto não existe inventário runtime real ligado ao SSL Manager. O schema continua candidate e não publicado.
- Alinhamento de task M2.5: o manifesto declara apenas `monitor_inventory`, e `register()` regista o handler com o mesmo ID, alinhado ao worker scope Core proposto. O handler exige reader task-bound, storage privada e método de reconciliação; falha fechado se qualquer dependência não estiver injetada. A verificação de expiração é somente uma sub-etapa interna depois da reconciliação do inventário, nunca uma task/scoped capability separada. Este alinhamento local não aprova a composição/catálogo: Atlas review e provider remoto do Servers Manager continuam pendentes.
- Revisão Atlas posterior: a correspondência técnica `monitor_inventory` foi aceite para M2.5. Scope candidato: `ssl.hosting` ativo; package capability `ssl-manager:inventory` (`resource_type="*"`); Registry types `server`, `hosting`, `domain`; relações `servers-manager.server.hosts_hosting` e `domain-watcher.domain.hosted_on`; `max_results=500`; sem feed, grants issue/renew, `core.events` ou notificações nesta fase. `ssl-manager:view`, `ssl-manager:diagnose` e `ssl-manager:verify` permanecem declarativas, sem concessão por omissão.
- Contrato candidate do Servers Manager: `servers_manager.certificate_inventory.v1`, operação fixa `server.certificate_inventory.read.v1`, com `inventory(server_ref, authorized_domain_refs, cursor=None, limit<=100)`. O host gera scope proof e valida contexto task-bound; o agente devolve page e host produz `PublicInventoryResponse` (`errors`, sem `request_id`, sem DER/PEM). SSL Manager associa os nomes projetados apenas a nomes canónicos de Domains e persiste refs/revisions após resolver relações atuais; nomes não provam ownership. Ainda falta source adapter/provider real e revisão final de isolamento/cursor; não catalogar nem publicar até à wheel final alinhada e provider tipado real.
- A probe de origem, se aprovada, é capability separada `core.server_origin_tls_probe.v1`, apenas em pedido autenticado com `ssl-manager:diagnose`; assinatura candidate `probe_origin(server_ref, domain_ref)`. Core deriva binding/SNI/endpoint. Limites candidate: 3 s, rate limit por servidor/domínio, concorrência 1, auditoria sanitizada; sem hostname/IP/porta/payload HTTP/redirect/DNS/CDN arbitrários. Continua desativada e nunca entra na task worker. DNS fica fora do catálogo M2.5 até existir wrapper por `domain_ref`; DNSSEC indeterminado por omissão e CDN sem fonte explícita não aprovada.
- Alinhamento do consumidor SSL ao schema `612ff72`: `PublicInventoryResponse` exige `status`, `partial`, `errors`, cursor e page limit; rejeita campos não allowlisted e nunca aceita refs de Domain adicionadas pelo manager. O binding usa correspondência exata com nomes canónicos entregues pelo Registry apenas depois de relation lookup; wildcard não cria associação automática. A UI revalida cada triplet Domain/Hosting/Server e permissão em cada pedido, pelo que detach/transfer deixa dados inacessíveis. Testes locais focados passaram 70/70 em 30-11; provider real, validação de cursor pelo host e catalogação ainda pendentes.

## Atualização de integração — 2026-11-30 (Core/agent v1)

- O Core tem agora commits candidatos locais `59c637e` (`feat(core): add scoped certificate inventory agent port`) e `443e6d2` (`test(core): enforce certificate inventory composition approval`) na branch `atlas/ssl-server-agent-host`, baseada na release DEV `e890fe3`. O adapter host-owned injeta a capability apenas no worker, usa a leitura task-bound, revalida composição e recursos, limita/audita o transporte e não expõe a port ao processo Web. Os 64 testes focados e o fluxo HTTPS loopback mTLS/HMAC/nonce foram reportados aprovados pelo Atlas; continuam alterações locais candidatas, não publicadas nem integradas no catálogo ativo.
- Atualização posterior da mesma branch: commit `86313b5` adiciona auditoria sanitizada para recusas de task/escopo, cursor e revogação antes do transporte. O Atlas reportou 65 testes Core focados aprovados, `py_compile` e `git diff --check` da branch completa desde `e890fe3`; worktree limpa. Este é o HEAD candidato atual, ainda sem push, catálogo ou DEV.
- Contrato agent v1 alinhado: o request HMAC autenticado inclui `authorized_domains: [{domain_ref, canonical_name}]`; `canonical_name` singular deriva de `metadata.fqdn` do Domain Watcher após leitura autorizada no Registry. O agente valida a correspondência exata com `authorized_domain_refs` e usa apenas esses nomes; o Core volta a filtrar a projeção pública. O scope contém claims task/service/package/composition e resource/relation scope realmente disponíveis, refs e revisões, sem `account_id`, IDs de grants ou claims Core inexistentes. O dispatcher autentica mTLS, envelope HMAC e nonce persistente antes de entregar ao handler o contexto peer selado.
- Na worktree candidata do Servers Manager, `unittest discover -s tests -p 'test_certificate*.py'` passou 65/65 em 30-11 e `git diff --check` passou. Isto cobre schema, handler, fonte/transport doubles e replay; não comprova leitura real nem isolamento de sistema operativo no CT. A atribuição da projeção `manager_errors` → `errors` ao Core host adapter foi corrigida no commit documental `82e5238`.
- O provider/agent foi commitado localmente em `0739002` (`feat(servers-manager): add isolated certificate inventory agent`); a correção de fronteira do schema ficou no commit documental `82e5238`. A source continua com collector injetado (`CaddyReadOnlyCollector` Protocol), sem leitor real; os testes são sobre fixtures/doubles.
- Atualização Servers Manager posterior: commit `3d179ac` adiciona um consumer local de snapshots sanitizados Caddy/Certbot, frescos até 5 minutos, com filenames fixos, verificações POSIX de owner/permissões/openat/O_NOFOLLOW e cursor composto HMAC dentro do limite do agente. Certbot lê DTO sanitizado quando existir `certbot-inventory.json`; sem snapshot continua unavailable. Repeti a suite focada no runner local: 72 testes passaram, 3 checks POSIX foram ignorados no Windows; `pip check`, `compileall` e `git diff --check` passaram. O Atlas reviu e aceitou tecnicamente o consumer/contrato como candidato, mas não aprovou catálogo ou DEV. O owner do producer isolado e ACL/configuração do snapshot é Atlas/Core host, em coordenação com o owner Caddy/host; Servers Manager mantém handler/DTO/consumer e SSL Manager apenas consome a port. Producer host-isolated ainda não existe, portanto isto não é descoberta remota nem leitura real do CT. O Atlas recomendou vincular também o limite global do pedido em todos os tokens do cursor composto; o Servers Manager está a corrigir/testar esse ponto antes de fechar a tranche.
- Coordenação M3 com Domain Watcher em 30-11: confirma-se que não há feed/evento operacional ativo nem dependência de alteração no plugin Domain Watcher. A proposta Core candidate (branch referida `feature/ssl-core-integration`, HEAD `ec8e6e27…`, ainda a reconciliar com a branch Atlas Core atual) declara `core.resource.relation.attached`, `.detached`, `core.resource.updated` e `.revoked`; `.changed` fica reservado e transferência é detach+attach. Envelope candidato contém `event_id`, `event_type`, `occurred_at`, refs/revisões de recursos/relação, estado e `producer_id`, sem hostname, metadata ou account_id. Semântica candidate: entrega at-least-once ordenada; ack contíguo/idempotente depois de persistir o efeito; nova subscrição e lacuna/retention loss exigem snapshot/resync; reconciliação periódica permanece. Nada disto está ativo, catalogado ou aprovado para o SSL Manager; não usar Notification Dispatcher como lifecycle bus.
- Gate M2.5 inalterado e explícito: a interface `CertificateManagerSource`/collector ainda não implementa descoberta real de Caddy ou Certbot, nem prova que o processo remoto não alcança uma API Caddy mutável ou chaves privadas. O Certbot permanece unavailable quando não instalado. Não ativar catálogo nem instalar em DEV antes de existir collector isolado, autenticador/transporte real testado, validação de isolamento/cursor e revisão conjunta dos SHAs finais.
- Escopo candidato de catálogo permanece mínimo: `core.plugin_storage`, `core.worker_resource_reader`, `servers_manager.certificate_inventory.v1`; task `monitor_inventory`; serviço `ssl.hosting`; package capability `ssl-manager:inventory`; types `server`, `hosting`, `domain`; relações `servers-manager.server.hosts_hosting` e `domain-watcher.domain.hosted_on`; `max_results=500`. Sem `core.events`, feed, DNS snapshot, origin probe, notificações, emissão, renovação ou grants adicionais.
- Próxima sequência: concluir e commitar o provider/agent com schema e exemplos alinhados; revisão independente Core + Servers + SSL e golden flow ASCII loopback; implementar e provar o collector estritamente read-only em laboratório autorizado; só então solicitar revisão/aprovação Atlas para instalação read-only em DEV. A validação real no CT 47001 continua pendente e não foi feita nesta atualização.
- Atualização de cursor do Servers Manager: commit local `1b2deed` vincula todos os cursores compostos HMAC ao âmbito integral (server, nomes autorizados, gestores fixos, limite global, fase, limite da fase e cursor interno). Acrescenta regressões para alteração de âmbito e adulteração de cabeçalho/cursor; validação independente nesta worktree passou 72 testes focados, com 3 testes POSIX ignorados no Windows, e `git diff --check` passou. Worktree do provider limpa; sem catálogo, push, instalação ou alterações CT.
- Proposta host-side do Atlas: branch local `atlas/ssl-snapshot-producer-proposal`, commit `f951538`, define publisher isolado, sanitizador e publicação atómica dos dois filenames fixos, sem instalar nem selecionar paths de origem. O documento não aprova nenhum path Caddy/Certbot: versão, storage/source observacional e ACL ainda têm de ser confirmadas pelo owner host/Caddy; sem API Admin mutável, shell, CLI ou leitura de private keys. Continua proposta local, sem producer real, transporte ativo, DEV ou catálogo.
- Confirmação do mecanismo remoto: `INFRASTRUCTURE.md` e `docs/AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md` documentam `codex-ct exec` apenas para CT 47000; a instrução proíbe `node1.ps1`. Não encontrei canal documentado/autorizado para CT 47001. Logo, a antiga observação M1 do Caddy não autoriza repetir consultas por um caminho diferente. Não foi feito acesso remoto nesta continuação. Gate externo mínimo: owner host disponibilizar/documentar uma operação read-only limitada ao CT 47001 ou confirmar de forma sanitizada versão/storage/source pública e ACL necessárias ao producer. Até lá, preservar consumer/proposta em branches locais e não instalar/ativar catálogo.
- Revisão independente do producer candidate `cc1708a`: suite local repetida, 10 testes executados (8 OK, 2 POSIX ignorados no Windows); isto não valida ACL/atomicidade Linux. Encontrada discrepância de isolamento pendente: `CertificateSnapshotProducer` chama a fonte apenas com `server_ref` e publica todos os `configured_names` e DER; a proposta diz filtrar a fonte pelos Domains autorizados. A decisão tem de explicar o boundary host trusted e como `authorized_domains`/SANs são filtrados antes de qualquer resposta ao Core/plugin, ou alterar o contrato/fonte para fazê-lo. Também falta definir e testar se `status=complete` com `items=[]` é um baseline vazio autoritativo; falha de descoberta não pode apagar silenciosamente a última snapshot válida. A revisão foi enviada ao Atlas; até resposta/correção, `cc1708a` é candidato não aceite para integração, catálogo ou DEV.
