# Resource Change Feed v1 — proposta Core

**Estado:** implementação candidata local em `feature/ssl-core-integration`; requer revisão Atlas e aprovação host/catalog antes de ser contrato ou operação disponível.
**Consumidor inicial:** reconciliação SSL Manager de Domain→Hosting. O contrato não é exclusivo desse plugin.

## Contrato

O Resource Registry grava mudanças confirmadas em relações dentro da mesma transação SQLite que cria, altera ou revoga a relação. No-op idempotente não cria evento. Atualização de metadata de recurso relacionado gera `core.resource.updated`; desativação de provider, revogação de recurso e desaparecimento de servidor Core geram tombstones na transação que marca as relações indisponíveis. Alterar o destino de uma relação é atualmente `detached` seguido de `attached`, porque Registry v1 não oferece uma operação de mudança atómica. O feed não substitui `context.resources`, não é event bus genérico de notificações e não autoriza o consumidor a operar sobre os refs.

Eventos v1:

- `core.resource.relation.attached`
- `core.resource.relation.changed` — reservado até existir mutação de relação com revisão definida
- `core.resource.relation.detached`
- `core.resource.updated` — metadata, serviço ou estado de um endpoint relacionado mudou
- `core.resource.revoked` — recurso ou provider de uma relação já não está ativo

Envelope sugerido:

```json
{
  "event_id": "opaque-stable-id",
  "event_type": "core.resource.relation.attached",
  "occurred_at": "2026-11-30T12:00:00Z",
  "relation": {
    "id": "opaque-relation-ref",
    "type": "domain-watcher.domain.hosted_on",
    "revision": 1,
    "state": "active"
  },
  "source": {"id": "opaque-domain-ref", "type": "domain", "revision": 4},
  "target": {"id": "opaque-hosting-ref", "type": "hosting", "revision": 2},
  "producer_id": "domain-watcher"
}
```

O Core deriva a conta para filtragem, producer, revisões e endpoint types dos registos validados; recusa valores de autoridade fornecidos pelo plugin/browser. O `ResourceChangeEvent` exposto ao plugin não inclui `account_id`, FQDN, metadata, config, credentials ou destinatários. Detach/revocation são tombstones mínimas. Uma transferência não transporta continuidade entre contas: revoga-se a referência na conta anterior e cria-se outra referência na nova, sem ligação cruzada.

## Subscrição e consumo

A subscrição é host-owned na distribuição, vinculada a plugin e task concreta, com allowlists `change_event_types`, `resource_types` e `relation_types` dentro de `worker_resource_scopes`. A composição worker não aceita subscription, task ID, conta ou service ID indicados pelo callback. A task chama `resource_changes()` para criar o cursor antes de iniciar o inventário completo; depois do scan consome os eventos acumulados. A reconciliação completa periódica recupera drift e cobre mudanças anteriores à criação inicial do cursor.

API conceptual dentro de `core.worker_resource_reader`:

```python
if not plugin_storage.initial_reconciliation_complete():
    reader.resource_changes()  # inicializa o cursor; primeira resposta é vazia
    reconcile_all_current_registry_resources()
    plugin_storage.mark_initial_reconciliation_complete()
for event in reader.resource_changes(limit=100):
    reconcile_from_current_registry(event)  # resolve novamente refs atuais
    plugin_storage.persist_result(event.event_id)
    reader.ack_resource_change(event.event_id)  # só depois de persistir o estado local
```

O Core mantém cursor/entrega durável por plugin, task e hash da subscrição. `resource_changes(limit=100)` devolve uma sequência ordenada de `ResourceChangeEvent` sem `account_id` ou metadata; `ack_resource_change(event_id)` confirma apenas o próximo evento correspondente à subscrição e é idempotente para eventos já confirmados. A entrega é at-least-once, limitada e retomável após restart; o handler deduplica pelo `event_id` e confirma só depois de persistir o estado local. O cursor só avança a eventos confirmados contiguamente. Não se promete exactly-once perante falha entre a gravação do plugin e o ack.

Cada poll e ack revalida composição Desired=Applied, plugin/task, subscrição, conta ativa, serviço ativo, package capability e allowlists de endpoint/relação. Um evento apenas pede reconciliação; antes de usar dados ou apresentar estado, o consumer resolve novamente os refs pelo worker reader. Revogação de entitlement/serviço ou remoção do scope impede futuras entregas; comportamento de tombstones requer política explícita para permitir que o consumidor autorizado feche o alerta sem voltar a ler metadata revogada.

## Mapeamento para SSL Manager

Para `monitor_inventory`, o scope previsto é `ssl.hosting` ativo + package capability `ssl-manager:inventory`, `resource_types=(domain, hosting, server)` e relações `domain-watcher.domain.hosted_on` e `servers-manager.server.hosts_hosting`. O worker começa por enumerar recursos autorizados e percorre arestas de saída; o feed informa quando repetir a reconciliação, mas não revela ownership por hostname. Permissões `ssl-manager:view` e package capability continuam distintas.

Após evento, o SSL Manager lê os recursos atuais com o reader, encontra o servidor através das relações canónicas, determina quais refs de Domain estão autorizadas e só então chama a capability read-only de certificados. Não usa o Notification Dispatcher para consumir mudanças de Registry.

## Testes obrigatórios

1. Attach cria exatamente um envelope transacional, com account, refs e revisions derivados do Registry.
2. Attach inválido para outra conta, serviço suspenso, provider revogado ou relação não declarada cria zero eventos.
3. No-op não emite novo event ID; entrega repetida mantém o mesmo `event_id`.
4. Detach, atualização de recurso e revogação criam eventos sem metadata do recurso.
5. Falhas antes do handler, durante handler e antes de ack entregam novamente sem perda; idempotência é do consumidor.
6. Dois workers não conseguem confirmar a mesma sequência fora de ordem nem perder cursor.
7. Revogar plugin, task, composição, serviço, entitlement ou scope entre poll e ack impede ack/entregas futuras.
8. Conta A nunca recebe refs/account ref de B; transferência gera eventos independentes e sem correspondência entre refs.
9. Subscrição sem scope de source, target ou relation não recebe o evento nem consegue consultar os refs.
10. Outbox não inclui nomes DNS, metadata, paths, tokens, chaves ou dados pessoais.

## Estado da implementação candidata

O branch Core cria `core_resource_change_outbox` e `core_resource_change_cursors` no mesmo SQLite privado do Registry. `relate`, `unrelate`, atualização de metadata relacionada, revogação de recurso, desativação de provider e desaparecimento de servidor Core escrevem eventos na mesma transação da alteração. Os testes locais cobrem append atómico, no-op, isolamento de conta, ordem, ack repetido e retomada após nova instância. A outbox ainda não tem política de retenção/compactação. Ainda faltam revisão de contrato Atlas, validação de integração com o SDK e promoção controlada; nenhum catálogo ou DEV foi alterado.

## Dependências e owner

Implementação pertence ao Core host-owned Resource Registry/worker: schema de outbox e subscriptions, gravação na transação da relação, lease/cursor/ack e reader task-bound. O Domain Watcher já declara Domain→Hosting e as suas rotas usam `relate`/`unrelate`; não deve criar feed próprio. O Notification Dispatcher continua exclusivamente para rendering/entrega de eventos notificáveis.

O Domain Watcher não precisa de implementar um feed próprio. A proposta inicial do Domain Watcher foi preparada em `worktrees/worktrees/domain-watcher/docs/domain-watcher-core-event-feed-proposal.md`, commit base `d2c45a1`.
