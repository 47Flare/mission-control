# SSL Manager — propostas de contratos host-owned

**Estado:** proposta de implementação para revisão Atlas e Servers Manager; nenhuma `port_key` aqui indicada está aprovada por este documento.

**Compatibilidade conhecida:** Plugin Contract 1.0, Core API 1.1.0, Resource Registry v1. Manter cada integração opcional e fail-closed até o composition root aprovar a distribuição, scopes e identidade necessários.

## Estado host verificado a 2026-11-30

Atlas comunicou release DEV atual `atlas-mcp-m2-core-e890fe3`, com oito plugins ativos/saudáveis; a branch Core SSL diverge e só pode ser integrada seletivamente. Isto não confirma que a distribuição SSL ou as propostas abaixo estejam no catálogo/runtime. O contrato genérico `core.plugin_storage` existe no Core, mas a aprovação específica SSL depende do catálogo host-owned. O worker/scheduler executa tasks declaradas, porém a identidade/scope `inventory-only` SSL continua candidate e em revisão.

O caminho para habilitar a distribuição é uma alteração host-owned ao catálogo/spec ativo, seguida de recomposição e verificação; o package não pode autoaprovar as suas `port_keys`. Não fiz alteração ao catálogo/serviços. Os contratos abaixo estão preparados para revisão Atlas/Servers Manager.

## M2.5 — inventário operacional read-only

M2.5 é independente de emissão. A proposta usa `core.plugin_storage`, task `monitor_inventory` de reconciliação completa periódica (sem feed/cursor de alterações nesta primeira fase) e uma capability Servers Manager read-only. Scope candidato: serviço ativo `ssl.hosting`, package capability `ssl-manager:inventory` (`resource_type="*"`), Registry types `server`, `hosting`, `domain`, relações `servers-manager.server.hosts_hosting` e `domain-watcher.domain.hosted_on`, com `max_results=500`. Não declara grants issue/renew, `core.events` ou notificações; `ssl-manager:view`, `ssl-manager:diagnose` e `ssl-manager:verify` são declarativas e sem grants por omissão. O SSL Manager não consulta SSH, shell, Caddy Admin API diretamente, disco do CT, SQLite de outro plugin ou caminhos de certificado.

### Portas propostas

Capability candidate de inventário: port key `servers_manager.certificate_inventory.v1`, com operação fixa `server.certificate_inventory.read.v1`, injetada apenas pelo host no contexto autorizado do worker. O schema candidate `servers-manager-certificate-source-v1` foi atualizado no Servers Manager em `612ff72e0ac882af7eeff19e16c2421854c4b6ad`; ainda não existe source adapter remoto nem provider runtime aprovado/publicado.

```python
inventory(
    server_ref: str,
    authorized_domain_refs: tuple[str, ...],
    cursor: str | None = None,
    limit: int = 100,  # máximo 100
) -> PublicInventoryResponse
```

`authorized_domain_refs` são resolvidos e autorizados pelo Core no mesmo Hosting/Server antes da chamada. O request interno do host também leva `package_capability`, `resource_scope`, `scope_proof`, deadline e revisions; o plugin não os cria. O agente devolve `CertificateInventoryPage`; o host valida e projeta `PublicInventoryResponse`, mapeando `manager_errors` para `errors`, removendo `request_id` e expondo apenas refs/names/metadados allowlisted. O Core filtra SANs e nomes de configuração pela interseção autorizada e não aceita selector de gestor fornecido pelo browser. A resposta pública não inclui Domain refs; o plugin associa nomes projetados a nomes canónicos dos Domains já resolvidos no Registry e guarda apenas bindings por refs e revisions, sem inferir account ownership. Metadados globais de certificado partilhado dependem de política explícita do host. A task reconcilia periodicamente toda a scope aprovada; não há feed nesta fase.

A observação TLS na origem é uma capability separada e candidate `core.server_origin_tls_probe.v1`, exclusivamente para pedido autenticado e permissão `ssl-manager:diagnose`, nunca para task worker:

```python
probe_origin(server_ref: str, domain_ref: str) -> ServedCertificateObservation
```

O Core revalida Domain→Hosting→Server e o binding do destino, deriva SNI/endpoint e liga apenas ao servidor associado. Não aceita hostname, IP, porta, socket, HTTP payload, redirect, DNS/CDN probe ou destino arbitrário do plugin/browser. Limites candidate: timeout 3 s, rate limit por server/domínio, concorrência 1 e auditoria sanitizada. Se a separação method-level não for garantida, manter esta probe fora da capability de inventário. O plugin deixa a probe desativada por omissão até aprovação e injeção host-owned. O contrato é apenas candidato, não publicado.

### Request/response do inventário

Pedido conceptual ao plugin (o envelope host-to-agent mais completo está no schema Servers Manager e nunca é montado pelo plugin):

```json
{
  "schema_version": 1,
  "operation": "server.certificate_inventory.read.v1",
  "server_ref": "srv_opaque_from_registry",
  "authorized_domain_refs": ["domain_opaque_authorized"],
  "manager_ids": ["caddy", "certbot"],
  "cursor": null,
  "limit": 100
}
```

Resposta projetada ao plugin (os identificadores/domínios são fictícios; distinta da página agente→host):

```json
{
  "schema_version": 1,
  "server_ref": "srv_opaque_from_registry",
  "observed_at": "2026-11-30T12:00:00Z",
  "next_cursor": null,
  "partial": false,
  "status": "complete",
  "items": [
    {
      "manager_id": "caddy",
      "manager_instance_ref": "mgr_opaque",
      "certificate_ref": "cert_opaque",
      "lineage_ref": null,
      "configured_names": ["lab.example.test", "www.lab.example.test"],
      "certificate_sans": ["lab.example.test", "www.lab.example.test"],
      "configuration_state": "active",
      "artifact_state": "present",
      "renewal": {"mode": "native_automatic", "state": "scheduled", "next_attempt_at": null},
      "issuer": "Example ACME Staging",
      "not_before": "2026-11-30T11:00:00Z",
      "not_after": "2027-02-28T11:00:00Z",
      "fingerprint_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "chain_status": "valid",
      "configured_binding_state": "matches_certificate",
      "source_observed_at": "2026-11-30T12:00:00Z"
    }
  ],
  "errors": []
}
```

Um objeto é um certificado/lineage, não um hostname. Um certificado SAN é uma entidade, mas nomes/SANs devolvidos são a interseção autorizada para os `authorized_domain_refs`, nunca a lista cross-tenant completa. Para uma observação global apenas do fingerprint/validade de certificado partilhado é necessária política explícita host-owned. `configured_names` deriva exclusivamente da configuração tipada aprovada do gestor, não de nomes fornecidos pelo plugin/browser. `configured_names` e `certificate_sans` são distintos, para detetar certificado configurado mas não emitido, certificado sem configuração e divergência. Lineages/Caddy storage indisponíveis produzem `artifact_state: "unknown"`, nunca uma conclusão inferida dos 38 nomes de policy. Cursor autenticado, limite duro server-side, timeout global e por gestor são responsabilidade da capability; parcial/unavailable nunca se transforma em ausência.

Estados allowlisted sugeridos:

- `configuration_state`: `active | inactive | absent | unknown`;
- `artifact_state`: `present | absent | pending | expired | invalid | unknown`;
- `renewal.mode`: `native_automatic | external | manual | disabled | unknown`;
- `renewal.state`: `scheduled | due | running | failed | not_applicable | unknown`;
- `chain_status`: `valid | invalid | incomplete | unknown`;
- `configured_binding_state`: `matches_certificate | configured_only | certificate_only | mismatch | unknown`.

Sem nomes de ficheiro/caminho, comandos, stderr, private keys, passwords, tokens, config integral ou saída bruta. O adapter não aceita filtros de texto livre. Certificado existente não prova ownership do tenant.

### Observação da origem

```json
{
  "schema_version": 1,
  "server_ref": "srv_opaque_from_registry",
  "sni": "lab.example.test",
  "observed_at": "2026-11-30T12:01:00Z",
  "tls_handshake": "ok",
  "hostname_matches": true,
  "chain_status": "valid",
  "issuer": "Example ACME Staging",
  "not_after": "2027-02-28T11:00:00Z",
  "fingerprint_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

O fingerprint/issuer/validade aqui descrevem o certificado servido pela origem nesse SNI. O request recebe `domain_ref` em vez de hostname; o Core deriva o SNI depois de validar Domain→Hosting→Server. O `PublicTlsProbe` do SSL Manager faz observação pública separada; nunca substituir uma vista pela outra.

### Autorização e isolamento M2.5

1. A capability é invocável apenas por distribuição SSL Manager aprovada pelo host, não pelo nome importável do módulo.
2. Em pedido cliente, descobrir `domain`, `hosting` e `server` com `context.resources.discover(type, permission="ssl-manager:view")`. Para cada Domain, obter Hosting pela relação `domain-watcher.domain.hosted_on`; para Servers, usar a relação canónica `servers-manager.server.hosts_hosting` (Server → Hosting). `related()` só percorre arestas de saída: listar Servers autorizados e cruzar os Hosting refs atuais, sem inventar Hosting → Server. Cada tipo/relação requer `resource_read_types`/`resource_read_relations` aprovados.
3. O Core revalida sessão, conta/membership/service ativos e `ssl-manager:view` nos endpoints origem/destino de cada relação. `servers:view` ou `hosting:view` não substituem a permission declarada pelo SSL Manager. Para Superadmin, resolver conta por `core.account_context` com `admin:accounts:view`, mantendo scopes Registry aprovados.
4. O Atlas aceitou a correspondência técnica do task ID `monitor_inventory` para M2.5. O scope candidate usa serviço ativo `ssl.hosting`, package capability `ssl-manager:inventory` (`resource_type="*"`), tipos `server`, `hosting`, `domain`, relações `servers-manager.server.hosts_hosting` e `domain-watcher.domain.hosted_on`, `max_results=500`, e reconciliação periódica completa sem feed na primeira fase. Não forjar identidade Superadmin nem aceitar account/service/ownership vindo de evento.
   - Contrato proposto: port key estável `core.worker_resource_reader`, contrato versionado `WORKER_RESOURCE_READER_V1`, capability object criada pelo composition root e entregue apenas ao handler exato da task aprovada. Não é `Identity(role=worker)` nem depende de sessão humana.
   - Enumerar apenas contas com serviço `ssl.hosting` ativo e package capability `ssl-manager:inventory`; a permission de UI `ssl-manager:view` não é autoridade do worker.
   - O callback não recebe `account_id`, `service_id`, permission, task ID nem hostname como autoridade. O Core deriva refs opacas e revalida por chamada: plugin/distribution, task enabled, composition Desired=Applied, serviço/entitlement, conta, resource, época/provider, tipos e relações. Auditoria com actor técnico plugin/task/composition e IDs pseudonimizados. Só read, sem shell/paths ou refs de emissão.
   - Exemplo: wrapper host entrega reader limitado ao `monitor_inventory`; handler chama `resources.discover("server")`, consulta relação Server→Hosting aprovada e descobre Domains autorizados. Core resolve Domains/Hosting/Servers e os respectivos SANs; o provider de inventário recebe apenas os `authorized_domain_refs` do Hosting/Server selecionado e devolve nomes filtrados. O host rejeita task/plugin/ref fora do contexto.
5. Antes e depois da recolha, o Core revalida associação ativa e entitlement de inventário/origem; refs revogados deixam de ser consultáveis. Permissões sugeridas: `ssl-manager:view`; `ssl-manager:diagnose` apenas para expor detalhes de diagnóstico. Entitlements de produto ficam por aprovar pelo Atlas.
6. Uma associação por certificado faz-se por SAN individual comparado com nomes de Domain resources canonizados pelo Core, depois de confirmar as relações Registry ativas Domain→Hosting e Server→Hosting. Matching do hostname só localiza candidato; não concede account/service ownership. Um SAN ligado a duas contas só aparece em cada contexto após autorização Core correspondente.
7. A storage usada é a `core.plugin_storage` privada aprovada. Guardar snapshots públicos com `observed_at`, refs opacas, fingerprint, SANs e origem. Nunca persistir autorização como cache; revalidar em cada leitura. Retenção proposta: snapshots atuais e histórico limitado por política host.
8. Scheduler proposto: tarefa read-only `monitor_inventory`, até 100 items por página e `max_results=500` por scope, timeout e intervalo aprovados pelo host, full reconciliation sem feed nesta fase. Cursor é apenas de paginação na chamada ao provider, não um cursor de change feed.

Erros estruturados, sem saída do sistema: `NOT_AUTHORIZED`, `RESOURCE_REVOKED`, `SERVER_UNAVAILABLE`, `MANAGER_UNAVAILABLE`, `PARTIAL_RESULT`, `CURSOR_INVALID`, `LIMIT_EXCEEDED`. Não converter falha de recolha em ausência de certificado.

## M3 — emissão automática, separada de M2.5

M3 necessita de contratos adicionais, nenhum habilitado por `ssl-manager:view`:

- feed durável host-owned de alterações Domain/Hosting com cursor, ack, replay, revision e dedupe;
- resolução Core de conta/serviço/hosting/server a partir de resource refs autorizadas;
- worker identity e revalidação de entitlement `ssl.issue` antes do claim e imediatamente antes do efeito;
- capability Servers Manager tipada `certificate_operation.v1`;
- `context.events.emit(...)` com associação via service key aprovado;
- staging ACME obrigatório em laboratório; emissão em CA pública desligada até aprovação independente e entitlement/grant aplicável.

Pedido proposto da operação (não é aceite pela porta M2.5):

```json
{
  "schema_version": 1,
  "operation_id": "op_opaque_idempotent",
  "server_ref": "srv_opaque_from_registry",
  "manager_id": "caddy",
  "action": "issue",
  "domain_refs": ["domain_opaque"],
  "names": ["lab.example.test"],
  "ca_profile": "acme_staging",
  "idempotency_key": "sha256:opaque-digest"
}
```

O Core verifica os `domain_refs` e deriva os nomes; `names` no pedido são comparação, não autoridade. O adapter rejeita nomes fora dos recursos, SAN set conflituoso, gestor duplo, entitlement ausente, DCV/DNS não pronto e `ca_profile` diferente de staging no laboratório. A operação chama o gestor nativo: Caddy mantém automação/renovação Caddy; Certbot mantém lineage/timers/hooks existentes. Não criar um segundo scheduler de renovação nem reescrever configs.

Resultado estruturado: `accepted | running | succeeded | retryable_failure | terminal_failure | conflict`, `operation_id`, `manager_id`, `started_at`, `finished_at`, `diagnostic_code` e fingerprint público (se emitido). Não devolver private key, output bruto ou paths.

Exemplo de evento de domínio, sujeito a aprovação de feed Core (não é `notification_events`):

```json
{
  "event_id": "evt_opaque",
  "event_type": "domain.hosting_attached",
  "resource_ref": "domain_opaque",
  "related_resource_ref": "hosting_opaque",
  "revision": 7,
  "occurred_at": "2026-11-30T12:00:00Z"
}
```

Este feed pertence a uma fase futura e não integra M2.5. Nesta primeira fase não se consome feed de alterações e não se emitem notificações nem se injeta `core.events`.

## Capability DNS genérica proposta ao Core (fora da aprovação M2.5)

Nome de trabalho `core.dns_snapshot`; contrato versionado `DNS_SNAPSHOT_V1`, reutilizável por qualquer plugin aprovado e não propriedade do SSL Manager. Request inclui `domain_refs` autorizadas (não strings arbitrárias do browser), `record_types=[A,AAAA,CNAME,CAA]` e flags DNSSEC/proxy. Response por nome/tipo inclui `status`, `partial`, `records`, TTL, cadeia CNAME, resolver/instante e `dnssec_state: secure|insecure|bogus|indeterminate|unsupported`. A decisão CAA considera regras de herança. Proxy/CDN inclui fornecedor, confiança e evidência; sem inferir proxy só por IP. Limites e cache auditável ficam no host.

Host controla timeout, batch e cache. A porta é estritamente read-only, sem aceitar nameserver/endereço DNS fornecido pelo chamador, e os scopes limitam os nomes às relações autorizadas. Resultado parcial nunca vira NODATA. A resposta `AD=false` sem qualificação não demonstra `bogus`.

## Estado dos contracts após revisão Atlas

Atlas aceitou tecnicamente o task ID `monitor_inventory` e o scope candidate descrito acima. O Servers Manager documentou a proposta `servers_manager.certificate_inventory.v1` / `server.certificate_inventory.read.v1` para inventário e `core.server_origin_tls_probe.v1` para probe autenticada separada. Ainda não existe source adapter remoto nem canal autorizado ao CT; estes nomes e shapes são candidates host-owned, não ports publicadas. Nada foi catalogado nem publicado.

O adapter host-owned deve ler só certificados públicos por abstrações de storage, calcular SHA-256 no host, parsear X.509/SAN e usar refs opacas. Só envia metadados/fingerprint; DER/PEM/chaves e configuração bruta não atravessam a port. Testes requeridos: isolamento de contas, relações/serviço/entitlement ativos, revogação, permission recusada, capability ausente, paginação/partial/cursor, SAN partilhado, wildcard, configured-only/certificate-only, Certbot ausente e validade separada de cadeia. A probe separada deve exigir `ssl-manager:diagnose`, negar Domain/Server não autorizado e não aceitar endpoints controlados pelo cliente.

## Sequência de pedidos

1. Atlas: rever o scope/capabilities e aprovar seletivamente a composição. Servers Manager precisa implementar o provider read-only de inventário; a probe separada só será implementada/ativada após aprovação explícita.
2. Atlas/Core: implementar/rever `WORKER_RESOURCE_READER_V1` sob `core.worker_resource_reader`; confirmar entitlement account-level de inventário ativo, storage privada, scheduler read-only e scopes Registry. Manter permission UI e entitlements M3 separados.
3. Atlas/Core: DNS genérico fica fora do catálogo M2.5 até existir wrapper `domain_ref`; não aprovar `core.dns_resolver` por um nome/string livre. DNSSEC mantém `indeterminate` por omissão; CDN sem fonte explícita não é aprovada. Feed durável Domain/Hosting é dependência de fase futura.
4. Depois de M2.5 passar testes de autorização/isolation e recolher snapshots do CT 47001 sem alteração, pedir revisão e aprovação Atlas para publicar em DEV read-only.
5. A publicação read-only não ativa nem autoriza `certificate_operation.v1`, emissão, renovação, hooks ou alteração de certificados existentes.
