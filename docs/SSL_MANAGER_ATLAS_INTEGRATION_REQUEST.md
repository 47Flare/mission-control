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
2. Definir permissões suportadas: `ssl-manager:view`, `ssl-manager:diagnose`, `ssl-manager:verify`, `ssl-manager:issue`, `ssl-manager:renew`, `ssl-manager:policy`, `ssl-manager:admin`, `ssl-manager:inventory:global`. O plugin não reclama que os grants estejam atribuídos por omissão.
3. Confirmar service entitlement IDs genéricos para `ssl.included`, `ssl.issue`, `ssl.renew`, `ssl.origin_inventory` e `ssl.diagnostics`; o host valida entitlement em cada operação e também para worker. A vista `core.service_entitlements` disponível na branch é autenticada por pedido e não constitui autorização de worker.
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

O Notification Dispatcher (`atlas-notification-dispatcher-00eeb25`) está publicado no DEV e declarações `notification_events` são suportadas. O worker de plugins também tem release DEV documentada, mas a tarefa deste plugin não está no catálogo/Desired/Applied. A extensão de storage privado e scheduler está implementada no branch Atlas, mas requer source/port approval e confirmação da composição aplicada. Solicita-se aprovar storage privado `ssl-manager` com migrations transacionais. O worker deve:

- executar separado do processo Web, com heartbeat, timeout, claim atómico e recuperação de lease;
- chamar handlers com identidade de serviço `ssl-manager-worker`, permission/entitlement explícitos e scope limitado por hosting;
- suportar lock por conjunto canónico de nomes e operation idempotency key;
- jamais executar script/argumento vindo do evento ou browser;
- auditar pedidos, aprovação, início, resultado e reconciliação com `operation_id`, sem secrets nem output bruto do subprocesso;
- passar lista fechada de argumentos ao adaptador Servers Manager e limitar duração, saída e número de nomes.

O `OperationQueue` do package é apenas prova de semântica SQLite local e não deve ser montado como worker host.

### Identidade de worker e entitlements

O `core.service_entitlements.limits_for_service(...)` publicado é uma vista de pedido autenticado: requer identidade Core atual e `ClientContext` válido. Não serve para um worker background e o plugin não deve falsificar sessão ou enumerar contas. Para tarefas periódicas, solicita-se um contexto worker service identity que entregue uma referência de conta derivada do recurso, valide associação ativa, entitlement/permission e revogação antes de cada operação, e permita emitir notificação usando a associação `service_key`. A única task declarada é `monitor_inventory`; sem reader, storage e reconciler host-approved, não executa inventário nem ações externas.

## Porta de operações Servers Manager

Solicita-se uma capability host-owned e por plugin, versão 1, semelhante a:

- `certificate_inventory(server_ref, manager_ids=("caddy", "certbot"), limit=...)` → allowlist de metadados públicos e resultado sanitizado;
- `certificate_operation(server_ref, action="issue"|"renew"|"verify", manager_id=..., names=..., lineage_ref=..., operation_id=..., staging=True)` → operação tipada e auditoria.

Não pode aceitar comandos shell/caminhos do plugin/browser. O executor do servidor deve usar identidade least-privilege e expor modo read-only separado das ações. O plugin nunca recebe ficheiros `.key`, password, private key, Caddy admin API pública, nem configuração completa a reescrever.

## Notificações e auditoria

O manifesto do SSL Manager já declara `notification_events` tipado e os quatro IDs de evento. O host continua a ter de aprovar distribuição, service key `ssl.hosting`, permissões e composição aplicada. `resource_field` usa `resource_id` opaco do Registry para silenciamento; o domínio é um campo de apresentação separado e nunca é tratado como ID de recurso.

O worker cria/atualiza alerta local e publica referência/diagnóstico sanitizado; nunca escolhe email/destinatário do payload.

Eventos declarados nesta versão: `ssl.certificate.expiring`, `ssl.certificate.issuance_failed`, `ssl.certificate.renewal_failed` e `ssl.certificate.problem_resolved`. O projeto local de alerta também distingue expiração, conflito de gestores e outros diagnósticos; esses casos não são ainda eventos Dispatcher declarados.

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
- Atualização Servers Manager: foi documentado em branch paralela o contrato candidate `core.server_certificate_source.v1` e a operação fixa `server.certificate_inventory.read.v1`. Ainda não existe source adapter remoto nem canal autorizado para consultar o CT; por isso não há inventário runtime real ligado ao SSL Manager. Os nomes e shapes também dependem de revisão/aprovação host-owned. Nenhuma destas alterações foi publicada em DEV; aprovação do catálogo SSL e autorização da capability continuam pendentes.
- Alinhamento de task M2.5: o manifesto declara apenas `monitor_inventory`, e `register()` regista o handler com o mesmo ID, alinhado ao worker scope Core proposto. O handler exige reader task-bound, storage privada e método de reconciliação; falha fechado se qualquer dependência não estiver injetada. A verificação de expiração é somente uma sub-etapa interna depois da reconciliação do inventário, nunca uma task/scoped capability separada. Este alinhamento local não aprova a composição/catálogo: Atlas review e provider remoto do Servers Manager continuam pendentes.
