# Proposta para revisão — Resource Change Feed e DNS Resolver

**Estado:** proposta, sem aprovação nem implementação no Core.
**Referências consultadas:** Resource Registry v1 e `core.dns_resolver` publicados no standalone DEV; Domain Watcher `feature/domain-watcher` em `d2c45a11e2d6b7f50c14600ad6acc4506e9b5b36`; Core/DevOps `feature/mc-devops-01` em `2afa4f6f262336425177e80584773b9f93f7674b`.

## Objetivo

Disponibilizar mudanças de relações entre recursos a consumidores autorizados através de entrega durável ao worker, sem transformar `context.events`/Notification Dispatcher num event bus nem permitir acesso à store de outro plugin. Estender a porta DNS existente de forma aditiva e genérica.

## 1. Resource Change Feed

### Origem e semântica

O produtor deve ser o Resource Registry/Core, no limite transacional onde a relação é criada ou removida. O feed deve ser genérico para relações registadas, não específico de Domain Watcher ou SSL Manager. O evento representa a alteração confirmada no Registry; não substitui o recurso nem confere autorização para o consumir.

Eventos propostos:

- `core.resource.relation.attached`
- `core.resource.relation.changed` (reservado; só publicar quando existir operação real de alteração de relação)
- `core.resource.relation.detached`
- `core.resource.revoked` (recurso de origem ou destino revogado/inativado)

`register`/`update` podem ser adicionados como eventos genéricos de recurso se houver consumidores que os necessitem; não são necessários para o primeiro caso de Domain → Hosting. Não emitir evento quando uma operação idempotente não altera estado/revisão.

### Envelope mínimo

```json
{
  "event_id": "opaque-stable-id",
  "event_type": "core.resource.relation.attached",
  "occurred_at": "RFC3339 UTC",
  "account_id": "host-resolved-account",
  "relation": {
    "id": "opaque-relation-ref",
    "type": "domain-watcher.domain.hosted_on",
    "revision": 1,
    "state": "active"
  },
  "source": {"id": "opaque-resource-ref", "type": "domain", "revision": 4},
  "target": {"id": "opaque-resource-ref", "type": "hosting", "revision": 2},
  "producer": {"plugin_id": "domain-watcher", "service_id": "host-validated-service-id"}
}
```

O Core preenche `account_id`, produtor/serviço e revisões a partir dos registos validados; não aceita estes campos como autoridade fornecida pelo browser ou pelo plugin. O payload não inclui FQDN, metadata, credenciais ou dados de destinatários. Para `detached`/`revoked`, manter os IDs opacos, revisões e estado terminal, sem devolver metadata do recurso revogado. A entrega é scoped à conta e às permissões do consumidor.

### Subscrição e entrega

Adicionar extensão versionada, por exemplo `resource_subscriptions`, ao manifesto do consumidor, com `event_types`, `resource_types`, `relation_types` e permissões necessárias. O host só compõe subscrições aprovadas na allowlist. API conceptual no worker:

```python
context.resource_events.consume(subscription="ssl-manager.domain-hosting", handler=handle)
```

O Core mantém outbox/cursor durável por consumidor, entrega pelo worker supervisionado com semântica **at-least-once**, retry/backoff e chave de deduplicação `event_id`. O cursor só avança após confirmação do handler. O handler deve ser idempotente; não prometer exactly-once perante falha entre o efeito do consumidor e o ack. Revalidar a subscrição, estado do plugin/serviço e authorization antes de cada entrega. A revogação remove futuras entregas que já não estejam autorizadas; a tombstone só pode ser entregue a consumidor que ainda tenha scope válido para o recurso/conta.

Depois de receber evento, o SSL Manager volta a chamar `context.resources.get/related` com a permissão e contexto atuais. O evento apenas sinaliza que deve reconciliar; não autoriza operação de certificado nem substitui a leitura atual do Registry.

### Mapeamento Domain Watcher e transferência

O manifesto atual declara `domain-watcher.domain.hosted_on` (`domain` → `hosting`). As rotas existentes `POST /domains/<id>/hosting` e `DELETE /domains/<id>/hosting` usam `context.resources.get/related/relate/unrelate`; a associação exige domínio verificado, alvo `hosting` ativo e mesma conta. O Domain Watcher guarda `relation_id` na sua store para revogação após restart. Isto é suficiente para produzir eventos genéricos no Registry sem alterar o contrato de domínio nem a semântica das rotas.

Attach publica `attached` apenas após commit da relação; detach publica `detached` após remoção. O `changed` fica sem emissões até haver atualização definida pela API. Se a alteração de relação e outbox não puderem ser transacionadas juntas, o Registry deve criar o registo de feed dentro da mesma transação que confirma a relação; não depender de emissão posterior best-effort do plugin.

Na transferência de conta, o Domain Watcher invalida o recurso antigo e publica/regista uma nova referência na conta de destino. O feed entrega a revogação apenas no âmbito antigo e a nova referência apenas no âmbito novo; nunca inclui ligação cruzada, FQDN ou metadata que revele o destino. Os consumidores não devem inferir continuidade de identidade entre referências. Cada entrega volta a validar conta, serviço, recurso e permissão; IDs de associação de serviço podem mudar após remoção/recriação.

### Consistência entre a store do Domain Watcher e o Registry

O Registry pode gravar a mutação e o respetivo evento atomicamente, mas não partilha uma transação com `core.plugin_storage` do Domain Watcher. O feed garante consistência **Registry → evento**, não atomicidade entre o estado operacional do plugin e o Registry. Estes casos devem permanecer explícitos para consumidores e operadores:

- **Renomeação/FQDN:** `admin_edit_domain` primeiro persiste a renomeação no Domain Watcher e depois republica o recurso com `register_domain_resource`. Se a chamada ao Registry falhar, a rota pode responder erro depois de a store do plugin já ter o nome novo; não há `core.resource.updated`, e uma reconciliação que leia apenas o Registry continuará a ver metadata antiga. O Domain Watcher precisa de retry/reconciliação da publicação a partir da sua própria store; o consumidor SSL deve manter reconciliação periódica e não assumir que o feed substitui essa reparação.
- **Attach:** `relate` pode confirmar Registry+feed antes de o Domain Watcher persistir `relation_id` localmente. Falha da transação local deixa relação ativa no Registry mas sem ID no estado local. O endpoint de associação pode reparar repetindo a associação ao mesmo target, mas o endpoint de remoção depende do ID local; é necessário teste e procedimento de reconciliação.
- **Detach:** `unrelate` pode confirmar Registry+feed antes de o Domain Watcher marcar a relação local como removida. Se a escrita local falhar, o Registry já não devolve a relação ativa enquanto o registo local ainda diz `active`; o retry do endpoint atual pode terminar em conflito e exigir reconciliação local. O consumidor deve processar o tombstone independentemente da resposta HTTP que originou a mutação.
- **Mudança de alojamento:** detach e attach são commits separados. Uma falha entre ambos deixa o domínio sem alojamento; o feed expõe corretamente o estado intermédio. Consumidores têm de reconciliar após cada evento e também aceitar uma relação ausente como estado válido.
- **Transferência de conta:** invalidação antiga e registo na conta nova são passos separados. Falha pode deixar publicação apenas revogada ou apenas parcialmente atualizada. O feed não revela a nova conta a consumidores da conta antiga; a publicação nova tem de ser retomada pelo Domain Watcher.

O `core.resource.updated` resolve a lacuna de **mudança de metadata depois de ela chegar ao Registry**, incluindo FQDN novo. Não corrige falhas anteriores à chamada, nem é uma transação distribuída. A correção durável exige reconciliação do próprio provider: comparar/republicar recursos autorizados da sua store e preservar retry de mutations incompletas. Não usar o feed SSL para ler ou reparar a store do Domain Watcher.

### Testes obrigatórios

1. **Attach:** relação criada na mesma conta/serviços ativos gera um evento, revisão e account context corretos; consumidor autorizado recebe-o e volta a consultar o Registry.
2. **Attach inválido:** relação para outra conta, alvo revogado/inativo ou relação não declarada falha sem evento.
3. **Idempotência:** retry da mesma mutação não cria novo evento; entrega repetida com o mesmo `event_id` não duplica efeito do consumidor.
4. **Change:** mudança real incrementa revisão e gera um evento; no-op não gera evento.
5. **Detach:** tombstone durável após `unrelate`; evento não reaparece em cada ciclo de worker.
6. **Retry/restart:** falha antes do handler, durante handler e antes do ack; restart retoma cursor e entrega pelo menos uma vez sem perder evento.
7. **Revogação:** revogar recurso/serviço ou permissão durante backlog impede entregas seguintes que deixaram de estar autorizadas.
8. **Transferência:** conta antiga recebe apenas revogação antiga; conta nova recebe apenas recurso novo; nenhum consumidor de uma conta descobre a outra.
9. **Concorrência:** dois workers não perdem nem confirmam duas vezes a mesma mensagem; locks/leases com expiração e recuperação.
10. **Isolamento:** consumidor sem scope de `domain`, `hosting` ou relação não recebe evento nem consegue revalidar recurso.
11. **FQDN antes/depois do Registry:** falhar a chamada `register` depois da renomeação local não deve produzir falso evento; retry/reconciliação do Domain Watcher publica a revisão nova e então há `core.resource.updated` sem FQDN no envelope.
12. **Falha local após attach:** simular falha ao persistir `relation_id` depois de `relate`; confirmar evento único no feed, relação Registry ativa, reparação repetindo associação ao mesmo target e capacidade posterior de detach.
13. **Falha local após detach:** simular falha ao persistir `unlinked` depois de `unrelate`; confirmar tombstone único, retry idempotente/reconciliação que limpa estado local e ausência de relação ativa.
14. **Mudança de target interrompida:** falhar o attach novo após detach antigo; confirmar duas transições ordenadas, estado final sem relação no Registry e recuperação posterior ao associar o novo target.
15. **Transferência parcial:** falhar entre invalidar/revogar referência antiga e publicar a nova; validar isolamento entre contas, tombstone antiga e retry seguro da publicação nova, sem expor continuidade cross-account.

## 2. Extensão aditiva de `core.dns_resolver`

A porta atual permite `MX`, `TXT` e `CNAME`, devolve `DNSResolution` com nome consultado/canónico, tipo, registos e TTL, e usa resolver do sistema sem cache do provider. A extensão proposta mantém `resolve()`/`query()` e acrescenta `A`, `AAAA` e `CAA`; consultas continuam limitadas, sem escolha de nameserver pelo plugin. A disponibilidade continua host-allowlisted.

Exemplo conceptual:

```python
result = resolver.query(domain_fqdn, "CAA")
# DNSResolution inclui dnssec_status e evidência sanitizada opcional
```

`DNSResolution` deve continuar a devolver RRsets observados, TTL e canonical name. Para CAA, primeiro disponibilizar o RRset bruto de cada nome consultado. Um campo opcional `caa_effective` só deve ser prometido quando o Core implementar e testar a semântica de CNAME, procura de CAA em antepassados e paragem na fronteira de zona conforme o standard; incluir `owner_name` que forneceu a política. Não converter ausência de CAA em autorização de emissão.

DNSSEC deve ser uma classificação de validação do resolver, não inferência do plugin a partir de DS ou do bit AD isolado:

- `secure`: cadeia validada por resolver confiável;
- `insecure`: validado como delegação sem DNSSEC;
- `bogus`: validação falhou;
- `indeterminate`: não foi possível concluir;
- `unsupported`: o backend não fornece validação verificável.

O resultado é por consulta/RRset e pode coexistir com erro/timeout. Se o backend do host não expuser uma resposta de validação confiável, devolver `unsupported` ou `indeterminate`; nunca declarar `secure` com base apenas em ausência/presença de AD de um upstream não autenticado. DNSSEC não transforma resultado DNS em prova de ownership.

### Autorização e deduplicação de consultas

A porta DNS atual recebe um nome genérico e a especificação exige que o plugin limite consultas aos domínios que o utilizador pode administrar. Para o caminho integrado, o consumidor deve primeiro resolver `domain_ref` via `context.resources.get(..., permission=..., context=...)` e usar apenas o FQDN allowlisted do recurso. Nenhum nome livre do browser passa diretamente à capability. Como melhoria de defesa em profundidade, o Core pode acrescentar `query_resource(domain_ref, ...)`, que resolve e autoriza o recurso antes da consulta, mantendo `query(name, ...)` para casos não ligados ao Registry sob políticas explícitas.

Para evitar consultas duplicadas, implementar cache host-owned respeitando TTL positivo/negativo, tipo e nome canónico; combinar queries idênticas em voo e oferecer batch limitado. Nunca servir resultado de outra conta se a política de cache incluir contexto de autorização; cache DNS pública pode ser compartilhada apenas depois da autorização individual, com a chave DNS separada do âmbito/decisão de acesso. Expor `observed_at`/`expires_at` e indicar hit/stale sem expor o resolver interno. O provider atual não tem cache; isto é extensão, não comportamento existente.

### Testes DNS host-side

- allowlist do port e recusa de distribuição não aprovada;
- A/AAAA/CNAME/CAA, respostas vazias, aliases e ciclos, TTL e normalização IDNA;
- CAA direto, herdado de antepassado, CNAME para nome com CAA, ausência de CAA e fronteira de zona;
- DNSSEC `secure`/`insecure`/`bogus`/`indeterminate`/`unsupported`, incluindo AD ausente sem falso `insecure`;
- timeout, NXDOMAIN, SERVFAIL, truncagem e resposta parcial sem classificar como dado válido;
- cache TTL, invalidação/expiração, deduplicação em voo e isolamento de batches;
- autorização de `domain_ref`, recurso revogado, conta errada e tentativa de nome arbitrário vindo do browser;
- garantir ausência de consultas ou ligações externas durante import/composição.

## Owner e estado de implementação

O owner competente é o responsável pelo Core modular, Plugin Manager, catálogo de capabilities, Resource Registry e worker host-owned. A documentação local identifica a equipa/área, mas não identifica uma pessoa nominal. A branch local `feature/mc-devops-01` é DevOps/build helper, não deve ser tratada como branch de implementação Core sem confirmação do owner.

Nada nesta proposta altera o Core, a configuração DNS ou o ambiente DEV. O Domain Watcher não passa a oferecer uma API de feed; espera o contrato host-side e continuará a usar apenas as APIs oficiais já disponíveis.
