# Servers Manager S02 — handoff Atlas DEV

Data: 2026-11-14  
Branch: `feature/servers-manager`  
Implementação: `3030989` (`feat(servers-manager): add VM and container hierarchy`) e `096d9e3` (`feat(servers-manager): show full infrastructure paths`); testes Registry: `8eda994`.
Base: commit S01 `0ca74c1`, contratos administrativos Atlas `c833ac3` e Resource Registry v1 da referência Atlas.

## Artefacto

- Distribuição: `47flare-servers-manager-plugin` 1.1.0.
- Wheel: `C:\Users\Montas\Documents\47flare\worktrees\artifacts\servers-manager-s02\47flare_servers_manager_plugin-1.1.0-py3-none-any.whl`.
- SHA-256: `9aba1f8cefa0d2dc4702f594f5e5fbbef85c0b10b3afa57ec139a7d53623a1c9`.
- Build offline com setuptools 84.2.1 e wheel 0.48.0, a partir do código final `096d9e3`. O conteúdo de `servers_manager/__init__.py`, `servers_manager/store.py` e `servers_manager/manifest.json` foi comparado byte a byte com o checkout.
- Instalação isolada em venv limpa, sem rede: `pip check` limpo; `importlib.metadata.entry_points(group="47flare.core.plugins")` carregou `servers_manager:create_plugin`; a factory devolveu `ServersManagerPlugin`; manifesto 1.1.0 carregado com `server`, `virtual_machine`, `container` e cinco relações.

## Contratos e implementação

Base: Plugin Contract v1.0, Core API 1.1.0, SDK oficial e Resource Registry v1. O manifesto mantém o tipo `server` S01 sem alteração, acrescenta `virtual_machine` e `container` e declara:

- `servers-manager.virtual_machine.hosted_on_server`
- `servers-manager.virtual_machine.hosted_on_virtual_machine`
- `servers-manager.container.hosted_on_server`
- `servers-manager.container.hosted_on_virtual_machine`
- `servers-manager.container.hosted_on_container`

O schema SQLite passa a 2 de forma aditiva; as tabelas e registos S01 são preservados. Instâncias têm UUID estável, host operacional único, associações explícitas por conta e validação de tipo/estado/conta/ciclos. O backend recusa retirar uma associação de host com descendentes ativos dependentes. Sem herança de contas.

O Registry usa `resolve_service_id("servers-manager.inventory", context=...)` por conta, `register`, `relate`, `unrelate` e `invalidate`. São guardados checkpoints/outboxes por recurso, relação e conta. O Core valida que a relação é declarada, ambos recursos estão ativos e pertencem à mesma conta. Como a v1 não revoga relações em cascata, o plugin revoga explicitamente relações antes dos recursos; o retry processa descendentes antes de hosts na revogação e hosts antes de descendentes na publicação. O plugin não usa `discover` para operações administrativas nem acede às bases do Core.

Metadata publicada das instâncias: nome, ambiente, estado administrativo, SO e tecnologia. Identificador externo e notas não são enviados ao Registry. As rotas continuam registadas com política Core e verificam Superadmin no backend; os POST usam CSRF do Core. A navegação continua restrita declarativamente a `superadmin`.

## Verificação

`tests/test_servers_manager.py`: 28 testes passaram contra os contratos oficiais, incluindo `SQLiteResourceRegistry` real. Cobertura acrescentada: criação/edição/arquivo por HTTP com Superadmin e CSRF; VM e container; caminho hierárquico servidor→VM→container; compatibilidade da migration S01; rejeição de ciclo, host incompatível e conta sem associação ao host; isolamento cross-account; aceitação/revogação Registry; retry após falha de relação; persistência depois de reabrir a SQLite.

Sem testes de integração com Proxmox, VMware, Hyper-V, KVM, LXC, Docker ou Podman: não há conectores nem operações remotas nesta missão.

## Estado DEV

A wheel não foi instalada nem ativada no Atlas DEV; não foi alterado Core, catálogo privado ou outro plugin. A publicação DEV só pode ser concluída pelo fluxo privado do Plugin Manager/administrador Atlas. O agente Atlas deve substituir a distribuição pela versão 1.1.0 e verificar o hash acima, mantendo o catálogo host-owned; depois instalar/ativar pelo fluxo oficial e executar a validação no Dashboard DEV. A S02 está testada localmente, mas a publicação real no Registry do DEV ainda não está comprovada.

## Git

Os commits de implementação/documentação são locais na branch `feature/servers-manager`; não foi feito push nesta missão. A branch parte do `0ca74c1` existente e preserva os commits anteriores.
