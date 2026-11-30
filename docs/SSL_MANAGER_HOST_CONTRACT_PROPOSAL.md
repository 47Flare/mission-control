# SSL Manager — propostas de contratos host-owned

**Estado:** proposta de implementação para revisão Atlas e Servers Manager; nenhuma `port_key` aqui indicada está aprovada por este documento.

**Compatibilidade conhecida:** Plugin Contract 1.0, Core API 1.1.0, Resource Registry v1. Manter cada integração opcional e fail-closed até o composition root aprovar a distribuição, scopes e identidade necessários.

## Estado host verificado a 2026-11-30

Consulta read-only ao deployment/Core em CT 47000 e à projeção sanitizada do catálogo: release ativa `atlas-pending-permissions-readonly-fba5068`; Core e worker ativos, oito plugins Desired=Applied=Active. O contrato genérico `core.plugin_storage` existe no código/release, mas o catálogo ativo só o aprova para Domain Watcher, Maily e SQL Manager; não há source/spec para `ssl-manager`. `core.events` está aprovado para Domain Watcher, não SSL Manager. O worker/scheduler executa tasks declaradas, mas não há identidade worker `inventory-only` aprovada para SSL Manager. `events`/Dispatcher é publicação de notificações, não consumer feed Domain→Hosting.

O caminho para habilitar a distribuição é uma alteração host-owned ao catálogo/spec ativo, seguida de recomposição e verificação; o package não pode autoaprovar as suas `port_keys`. Não fiz alteração ao catálogo/serviços. Os contratos abaixo estão preparados para revisão Atlas/Servers Manager.

## M2.5 — inventário operacional read-only

M2.5 é independente de emissão. Usa `core.plugin_storage`, tarefa de leitura periódica e duas operações Servers Manager read-only. Não declara nem recebe permissões de issue/renew. O SSL Manager não consulta SSH, shell, Caddy Admin API diretamente, disco do CT, SQLite de outro plugin ou caminhos de certificado.

### Portas propostas

Capability (nome de trabalho): port key estável `servers_manager.certificate_inventory.v1`, aprovada pelo host em `PluginSource.port_keys` e injetada em `CoreServices.plugin_ports`. O Servers Manager confirmou que não há provider equivalente nem SDK para exportar/injetar esta porta atualmente. `context.server_certificates` só será adicionado com extensão tipada do SDK; até lá, consumidor deve obter a chave do mapa host-injetado e falhar fechado.

```python
context.server_certificates.inventory(
    server_ref: str,
    authorized_domain_refs: tuple[str, ...],
    managers: tuple[str, ...] = ("caddy", "certbot"),
    cursor: str | None = None,
    limit: int = 100,
) -> InventoryPage

context.server_certificates.probe_origin(
    server_ref: str,
    domain_ref: str,
) -> ServedCertificateObservation
```

`authorized_domain_refs` são resolvidos e autorizados pelo Core no mesmo Hosting/Server antes da chamada. A capability filtra SANs/config names à interseção autorizada por conta. Metadados globais do certificado partilhado (fingerprint/validade) só são devolvidos após política explícita do host; caso contrário devolve apenas indicação de certificado partilhado. `probe_origin` recebe `domain_ref`; o Core deriva SNI e confirma Domain→Hosting→Server. A capability liga ao endpoint associado ao `server_ref`, nunca aceita hostname, IP, porta ou socket do browser. Handshake TLS apenas read-only.

### Request/response do inventário

Pedido JSON canónico:

```json
{
  "schema_version": 1,
  "server_ref": "srv_opaque_from_registry",
  "authorized_domain_refs": ["domain_opaque_authorized"],
  "managers": ["caddy", "certbot"],
  "cursor": null,
  "limit": 100
}
```

Resposta de exemplo (os identificadores/domínios são fictícios):

```json
{
  "schema_version": 1,
  "server_ref": "srv_opaque_from_registry",
  "observed_at": "2026-11-30T12:00:00Z",
  "next_cursor": null,
  "partial": false,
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
  ]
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
4. Em tarefa periódica, o worker comum atual não oferece leitor de Resource Registry account-scoped. O Atlas deve definir um contexto/capability worker read-only que enumere contas apenas por associação ativa `ssl.hosting`, confira tarefa/plugin/composição aprovada, permita `discover/related` só nos tipos/relações allowlisted e revalide associação antes de cada chamada. Não forjar identidade Superadmin nem aceitar account/service/ownership vindo de evento.
   - Contrato proposto: port key estável `core.worker_resource_reader`, contrato versionado `WORKER_RESOURCE_READER_V1`, capability object criada pelo composition root e entregue apenas ao handler exato da task aprovada. Não é `Identity(role=worker)` nem depende de sessão humana.
   - Enumerar apenas contas com serviço `ssl.hosting` ativo e entitlement de produto de inventário ativo (nome a confirmar no manifesto/Atlas). A permission request `ssl-manager:view` é declarada para UI de utilizador; no worker a authority é account-level entitlement, não grant de utilizador nem associação de serviço isolada.
   - O callback não recebe `account_id`, `service_id`, permission, task ID nem hostname como autoridade. O Core deriva refs opacas e revalida por chamada: plugin/distribution, task enabled, composition Desired=Applied, serviço/entitlement, conta, resource, época/provider, tipos e relações. Auditoria com actor técnico plugin/task/composition e IDs pseudonimizados. Só read, sem shell/paths ou refs de emissão.
   - Exemplo: wrapper host entrega reader limitado ao `monitor_inventory`; handler chama `resources.discover("server")`, consulta relação Server→Hosting aprovada e descobre Domains autorizados. Core resolve Domains/Hosting/Servers e os respectivos SANs; o provider de inventário recebe apenas os `authorized_domain_refs` do Hosting/Server selecionado e devolve nomes filtrados. O host rejeita task/plugin/ref fora do contexto.
5. Antes e depois da recolha, o Core revalida associação ativa e entitlement de inventário/origem; refs revogados deixam de ser consultáveis. Permissões sugeridas: `ssl-manager:view`; `ssl-manager:diagnose` apenas para expor detalhes de diagnóstico. Entitlements de produto ficam por aprovar pelo Atlas.
6. Uma associação por certificado faz-se por SAN individual comparado com nomes de Domain resources canonizados pelo Core, depois de confirmar as relações Registry ativas Domain→Hosting e Server→Hosting. Matching do hostname só localiza candidato; não concede account/service ownership. Um SAN ligado a duas contas só aparece em cada contexto após autorização Core correspondente.
7. A storage usada é a `core.plugin_storage` privada aprovada. Guardar snapshots públicos com `observed_at`, refs opacas, fingerprint, SANs e origem. Nunca persistir autorização como cache; revalidar em cada leitura. Retenção proposta: snapshots atuais e histórico limitado por política host.
8. Scheduler proposto: tarefa read-only `monitor_inventory`, máximo 100 certificados por página, timeout 30 s por servidor, intervalo configurável pelo host (default proposto 3600 s), backoff e idempotência por `(server_ref, manager_id, certificate_ref, fingerprint)`.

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

O consumidor persiste por `event_id` antes do ack e reconsulta Registry para obter associações/nomes atuais. Rejeita `account_id`, servidor, comandos, paths e grants escolhidos pelo emitente. A notificação só usa eventos declarados e `context.events.emit`; destinatários permanecem no Dispatcher/Core.

## Capability DNS genérica proposta ao Core (fora da aprovação M2.5)

Nome de trabalho `core.dns_snapshot`; contrato versionado `DNS_SNAPSHOT_V1`, reutilizável por qualquer plugin aprovado e não propriedade do SSL Manager. Request inclui `domain_refs` autorizadas (não strings arbitrárias do browser), `record_types=[A,AAAA,CNAME,CAA]` e flags DNSSEC/proxy. Response por nome/tipo inclui `status`, `partial`, `records`, TTL, cadeia CNAME, resolver/instante e `dnssec_state: secure|insecure|bogus|indeterminate|unsupported`. A decisão CAA considera regras de herança. Proxy/CDN inclui fornecedor, confiança e evidência; sem inferir proxy só por IP. Limites e cache auditável ficam no host.

Host controla timeout, batch e cache. A porta é estritamente read-only, sem aceitar nameserver/endereço DNS fornecido pelo chamador, e os scopes limitam os nomes às relações autorizadas. Resultado parcial nunca vira NODATA. A resposta `AD=false` sem qualificação não demonstra `bogus`.

## Resposta de revisão Servers Manager

O agente Servers Manager confirmou que o schema pode ser adotado como contrato read-only v1 sujeito a aprovação Atlas, e propôs exatamente a port key `servers_manager.certificate_inventory.v1` em `PluginSource.port_keys`, injetada pelo composition root. Não existe provider equivalente, executor de ligação, nem extensão SDK que permita criá-lo hoje sem inventar API; nenhuma alteração foi feita à sua worktree ou ao CT. O agente recomenda `ssl-manager:view` para inventário e `ssl-manager:diagnose` para probe/detalhes, separados da autorização Registry/worker.

O adapter host-owned deve ler só certificados públicos pela abstração de storage Caddy configurável, parsear X.509/SAN e fingerprint DER, usar refs opacas (HMAC interno se necessária estabilidade de lineage) e não expor paths, nomes de ficheiros, chaves ou configuração bruta. Testes requeridos: isolamento A/B, relações/serviço ativos, revogação, permission recusada, porta ausente, paginação/parcial, SAN partilhado, wildcard, configured-only/certificate-only, Certbot ausente, validade separada de cadeia e probe a recusar Domain não autorizado/endpoint controlado pelo cliente.

## Sequência de pedidos

1. Atlas: aprovar a port key/distribution e injetar capability host-owned; depois Servers Manager implementa o provider auditado de inventário e `probe_origin(domain_ref)`, exclusivamente read-only nesta entrega.
2. Atlas/Core: implementar/rever `WORKER_RESOURCE_READER_V1` sob `core.worker_resource_reader`; confirmar entitlement account-level de inventário ativo, storage privada, scheduler read-only e scopes Registry. Manter permission UI e entitlements M3 separados.
3. Atlas/Core: proposta DNS genérica é dependência separada, fora da aprovação M2.5; feed durável Domain/Hosting é dependência M3.
4. Depois de M2.5 passar testes de autorização/isolation e recolher snapshots do CT 47001 sem alteração, pedir revisão e aprovação Atlas para publicar em DEV read-only.
5. A publicação read-only não ativa nem autoriza `certificate_operation.v1`, emissão, renovação, hooks ou alteração de certificados existentes.
