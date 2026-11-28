# Servers Manager — medição de armazenamento de alojamentos

## Integração adotada

O Servers Manager consome exclusivamente a porta host-owned do Core:

```python
context.services.plugin_ports["core.customer_storage"].measure(
    resource_id=<ID canónico Registry do alojamento>
)
```

Para cada associação explícita, o plugin obtém o ID Registry da referência de alojamento dessa conta e pede ao Core a medição. Nunca aceita IDs Registry, caminhos, agentes ou endpoints do formulário. O Core continua responsável por revalidar provider, conta, serviço, estado e binding Filer. Uma resposta válida `complete` é publicada com `record(resource_id=..., usage_bytes=..., assigned_bytes=None, state="measured", measured_at=...)`. Uma árvore completa vazia pode registar zero.

Respostas `partial`/`unavailable`, falhas, IDs divergentes ou respostas inválidas não são registadas como consumo. A página apresenta o resultado incompleto/indisponível e preserva a última leitura válida do ledger. A medição usa o alojamento inteiro como unidade; sites não são somados adicionalmente. A operação é POST com CSRF Core e exige identidade Superadmin no backend.

Contrato consultado: Plugin Contract v1.0 / Core API 1.1.0, Resource Registry v1 e `HOSTING_STORAGE_MEASUREMENT_V1.md` (commit candidato Core `5f127a0c3d59c71852d12356d899bf70593160dd`).

## Estado operacional em 2026-11-28

- Servers Manager DEV: 1.5.11 ativo antes desta alteração.
- Core DEV: `atlas-storage-maily-port-fd096ef-r3`; health público 200; Core e worker ativos; oito plugins Desired/Applied.
- A publicação seletiva do meter através de MC-DEVOPS-CORE-01 foi recusada pelo promotor host-owned como `host_operation_failed`. O status posterior confirmou que a release ativa e a composição não mudaram. Não houve alteração de catálogo nem bypass.
- A composição ativa não contém Filer. Não foi encontrado um mecanismo operacional autorizado para provisionar o agente e o binding Filer sintético. O contrato candidato diz que a extensão não está operacional sem endpoint supervisionado e binding privado.
- O catálogo host-owned ainda não aprovou `core.customer_storage` para `servers-manager`; o manifesto do plugin não pode conceder essa aprovação.

Consequentemente, a interface mostra a medição como indisponível até o host injetar a porta aprovada. Esta build não prova uma medição real e não deve ser instalada como conclusão E2E.

## Handoff Atlas para desbloquear E2E

1. Investigar e corrigir o motivo host-owned da rejeição `host_operation_failed` e publicar o commit Core indicado via MC-DEVOPS-CORE-01; preservar o preflight, lock, backup e rollback.
2. Aprovar apenas `core.customer_storage` na entrada host-owned do `servers-manager` (não alterar ficheiros privados pelo plugin).
3. Disponibilizar um procedimento oficial e isolado para instalar/supervisionar um Filer agent e criar `hosting-storage-agents.json` privado, com bindings exclusivos a recursos Registry sintéticos A/B, roots sintéticas e endpoint/CA/key administrados no host. Não usar root comercial. O contrato exige que cada root agente pertença a um único recurso Registry canónico.
4. Após composição/allowlist, instalar esta distribuição pelo MC-DEVOPS-01 e validar medição completa, ledger, resumo de conta, parcial/indisponível sem apagar leitura válida e isolamento A/B.

O Core candidato não oferece no contrato público um endpoint para gerir o binding privado do Filer; esse provisionamento deve permanecer host-owned. O estado `monitoring_only` do resumo de armazenamento não é alterado pelo plugin.
