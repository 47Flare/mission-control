# Resource Registry: escrita administrativa delimitada

**Estado:** candidata local em `codex/resource-registry-admin-register-01`; ainda não publicada.
**Base:** release DEV `customer-nav-core-7c91b00` (`7c91b000462882c6e9703c7abcae12706cf57635`).

## Motivo

O Resource Registry publicado permite registo e revogação a partir do contexto de cliente. O fluxo administrativo de Maily resolvia corretamente um `ClientContext` para a conta selecionada e validava o serviço ativo, mas chamava o `register()` de cliente. Esse método exige uma sessão cliente selecionada; numa sessão Superadmin não existe esse contexto, pelo que a associação terminava em `client_context_required` e o endpoint devolvia HTTP 503.

## Alteração candidata

`ResourceRegistryView` acrescenta métodos separados `register_admin()` e `invalidate_admin()`. Cada escrita exige uma identidade Superadmin atual, contexto da mesma conta re-resolvido pelo Core, permissão funcional declarada e autorizada pelo Core, tipo declarado, plugin ativo e serviço próprio ativo. O registo valida esses requisitos novamente dentro da transação do Registry. A invalidação apenas revoga e exige revisão esperada. Ambos mantêm o isolamento existente de `register()`/`invalidate()` para clientes e geram eventos de auditoria distintos.

Maily passa a usar estas operações apenas nos fluxos administrativos de associação/revogação de domínios e caixas existentes. As gravações locais decorrem sob transação; falhas depois de criar a referência tentam revogá-la pelo método administrativo. As referências externas são determinísticas (`domain` ou ID remoto da caixa), permitindo replay idempotente depois de interrupção. As operações de cliente continuam no caminho normal e não recebem permissões administrativas.

## Validação local

Resultados confirmados nesta worktree:

- `tests.test_core_resource_registry`: 31 testes aprovados.
- `tests.test_maily_core_operations`: 22 testes aprovados.

Inclui isolamento entre contas, contexto/permissão ausentes ou cruzados, identidade cliente a tentar o caminho administrativo, auditoria, replay, associação administrativa de domínio/caixa e caminho de criação Superadmin sem uso do registo cliente.

## Limites

Esta candidata não altera o catálogo/allowlist host, dados de contas ou associações reais. O endpoint deve continuar protegido por Superadmin e CSRF. A publicação requer preflight e overlay seletivo do Core, seguida da wheel Maily construída do commit aprovado e instalação pelo executor oficial. A validação funcional em DEV só pode ocorrer depois de ambos os componentes estarem ativos.
