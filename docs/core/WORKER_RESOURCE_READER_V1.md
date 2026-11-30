# Worker Resource Reader v1 — contrato candidato

Versão proposta: `WORKER_RESOURCE_READER_CONTRACT_VERSION = 1.0.0`.

**Estado:** implementado nesta branch para revisão; ainda não é contrato publicado nem autorização no catálogo DEV.

## Objetivo

Permitir que uma tarefa periódica aprovada leia recursos do Core sem fingir uma sessão de utilizador ou receber `account_id` de payload. O reader reutiliza o Resource Registry, associações de serviço e package entitlements já existentes. Não concede operações de escrita, execução remota, emissão ou renovação.

## Aprovação host-owned

A distribuição tem de declarar no catálogo host-owned a port key `core.worker_resource_reader` e scopes por tarefa. O manifesto do plugin não pode conceder estes scopes. O Core injeta ao plugin apenas a vista scoped, enquanto a autoridade que vincula callbacks fica no worker durante a composição. O plugin não fornece validator, task ID ou composition ID.

Cada instância exige uma chave de auditoria HMAC com pelo menos 32 bytes. O Core deriva-a de segredo local persistente; não há fallback para hash simples.

Exemplo de scope no catálogo:

```json
{
  "task_id": "monitor_inventory",
  "service_key": "ssl.hosting",
  "package_capability": "ssl-manager:inventory",
  "resource_types": ["server", "hosting", "domain"],
  "relation_types": [
    "servers-manager.server.hosts_hosting",
    "domain-watcher.domain.hosted_on"
  ],
  "change_event_types": [
    "core.resource.relation.attached",
    "core.resource.relation.detached",
    "core.resource.updated",
    "core.resource.revoked"
  ],
  "max_results": 500
}
```

O Core só enumera contas com conta ativa, associação `ssl.hosting` ativa e package entitlement ativo `ssl-manager:inventory`. A permission `ssl-manager:view` é para pedidos autenticados da interface e não substitui a capability de pacote do worker. No formato de pacotes atual, a capability usa `resource_type="*"`; o filtro específico de Registry fica na allowlist host-owned da distribuição e no scope da tarefa. `service_limits` continua a representar quotas numéricas e não é tratado como autorização binária. A distribuição também precisa de `resource_read_types` e `resource_read_relations` que cubram os tipos/relações usados pela tarefa; o scope por tarefa não os pode alargar.

## API de tarefa

O composition root entrega um objeto apenas à distribuição allowlisted no modo worker. O wrapper do scheduler instala uma binding imutável para o `plugin_id`, `task_id` e `composition_id` concretos imediatamente em redor do callback. API proposta:

```python
reader = context.services.plugin_ports["core.worker_resource_reader"]
servers = reader.discover("server")
hostings = reader.related(server.id, "servers-manager.server.hosts_hosting")
current = reader.get(domain_ref)
```

O feed de alterações é uma extensão candidate v2 separada deste contrato v1, ainda sem aprovação. `resource_changes(limit=100)` devolverá `ResourceChangeBatch.events` ou `resync_required` com token; toda subscrição nova exige snapshot completo antes de eventos incrementais. `complete_resource_resync(token)` confirma o snapshot; se surgir uma lacuna durante o scan, o Core devolve `false` e exige novo scan. A retenção proposta é 30 dias / alvo de 1.000.000 eventos, com watermark por conta. A API de feed exige `CORE_REGISTRY_RESTORE_EPOCH` host-owned fora das bases; sem época configurada, as chamadas de feed falham fechadas. O cursor e a outbox são privados do Core; eventos não transportam conta, metadata ou hostname e não substituem nova resolução dos refs pelo reader. Esta alteração é incompatível e requer aprovação própria antes de ser considerada API.

Não existe argumento para conta, permission, serviço, task ID, endpoint remoto, hostname livre ou comando. `related` percorre apenas arestas de saída; para Domain→Hosting→Server, a tarefa deve resolver primeiro servidores autorizados por conta e seguir Server→Hosting conforme a direção canónica do Registry.

## Revalidação e limites

Cada operação revalida a binding da tarefa, a composição Desired=Applied, o estado do plugin, o package capability, a associação `service_key`, o recurso e serviço ativos, o provider e a época do Registry, bem como as listas host-approved de tipos e relações. A perda de qualquer condição falha fechada. `discover` e `related` têm máximo server-side; exceder o limite devolve erro sanitizado, sem devolver uma lista parcial como se estivesse completa. O objeto Resource não expõe `external_ref`.

Auditoria técnica inclui plugin, task e composition, ação, resultado e referências pseudonimizadas de conta/recurso. O plugin só recebe refs e metadados já publicados pelo Registry; os dados privados do plugin continuam na respetiva `core.plugin_storage`.

## Garantias e limites

- O reader permite apenas leitura; não há API para inserir ou atualizar recursos, relações, certificados ou configurações.
- O código do plugin é trusted code do host; esta API não é uma sandbox contra um plugin malicioso.
- Names/SANs, endpoint de origem e conteúdo de configuração pertencem ao provider. Uma capability de certificados deve receber refs de Domain autorizadas e filtrar campos cross-tenant antes de devolver resultados.
- A política de catálogo ainda tem de aprovar a port key, task scope, tipos/relações e package capability para cada distribuição.
- A implementação não foi publicada nem exercitada no CT. Os testes sintéticos locais não demonstram integração operacional do worker em DEV.

## Testes

`tests/test_core_worker_resource_reader.py` cobre binding de tarefa host-owned, impossibilidade de reutilizar uma autoridade independente, HMAC obrigatório, package capability derivada no host, allowlists de tipos/relações, direção de relações, composição obsoleta e auditoria pseudonimizada. Testes de administração devem cobrir pacotes expirados, associações suspensas, entitlement removido, conta encerrada e recurso/provider revogado antes de qualquer aprovação DEV.

