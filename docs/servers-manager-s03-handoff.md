# Servers Manager S03 — handoff Atlas DEV

Data: 2026-11-14  
Branch: `feature/servers-manager`  
Base preservada: `2269786c017a3c7234c5f13cbeef1a884299a365` (S02).  
Versão do plugin: `1.2.0`.

## Artefacto

- Wheel: `C:\Users\Montas\Documents\47flare\worktrees\artifacts\servers-manager-s03-r1\47flare_servers_manager_plugin-1.2.0-py3-none-any.whl`
- SHA-256: `affe734a9f07269f5770352d4359ee367b99eab166f43a67a24ff87ee9e8de4a`
- Build offline com setuptools 84.2.1 e wheel 0.48.0.
- A wheel foi instalada numa venv limpa. `pip check` passou; `importlib.metadata.entry_points(group="47flare.core.plugins")` carregou `servers_manager:create_plugin`, que devolveu `ServersManagerPlugin`. O manifesto instalado carregou como `servers-manager` 1.2.0, com cinco tipos e nove relações. Os ficheiros de pacote `__init__.py`, `store.py` e `manifest.json` coincidem byte a byte com a worktree.

## Contratos e instalação

- Plugin Contract v1.0 / Core API 1.1.0.
- SDK e contratos administrativos: `feature/atlas-admin-plugin-contracts`, commit `c833ac3c9d2044dc19c70b726329209682408dad`.
- Resource Registry v1: `feature/atlas-resource-registry`, commit `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`.
- Entry point: grupo `47flare.core.plugins`, nome `servers-manager`, valor `servers_manager:create_plugin`.
- Serviços: `servers-manager.inventory`; em cada conta a publicação resolve o ID real da associação ativa através de `resolve_service_id(..., context=...)` e da capability oficial `core.account_context`.
- Portas necessárias ao host: `core.account_context` e `core.account_directory`.
- `permissions: []`; as rotas têm política Core `core:authenticated` e verificam Superadmin no backend. Os POST continuam sujeitos a CSRF Core. Navegação declarativa mantém `roles: ["superadmin"]`.
- Resource read scopes: vazios. Este plugin só publica e relaciona os seus recursos.
- Entrada de catálogo, instalação da wheel e ativação são operações host-owned. Não foram alterados o Core nem o catálogo privado e a wheel não foi instalada no DEV.

## Dados e Registry

O schema passa aditivamente de 2 para 3; servidores, instâncias, associações e referências existentes são preservados. Alojamentos têm um host operacional direto (`server`, `virtual_machine` ou `container`); sites têm um alojamento principal. Contas de alojamento têm de ser subset das contas do host; contas de site têm de ser subset das contas daquele alojamento. Não há herança de contas.

Tipos publicados: `hosting` e `site`. Relações novas declaradas:

- `servers-manager.server.hosts_hosting` (`server` → `hosting`)
- `servers-manager.virtual_machine.hosts_hosting` (`virtual_machine` → `hosting`)
- `servers-manager.container.hosts_hosting` (`container` → `hosting`)
- `servers-manager.hosting.contains_site` (`hosting` → `site`)

O Registry recebe apenas nome, tipo de alojamento/aplicação, ambiente e estado administrativo. Descrição e identificadores internos não são enviados. As outboxes reprocessam publicação em ordem server→instância→alojamento→site e revogação na ordem inversa; relações são revogadas explicitamente antes do recurso. Atualizar ou arquivar um alojamento fica bloqueado enquanto sites filhos mantiverem referências ou relações publicadas nas contas afetadas. Retirar uma associação revoga apenas a referência dessa conta.

## Testes e compatibilidade

`tests/test_servers_manager.py`: 33 testes passaram contra o código publicado dos contratos Atlas citados, incluindo `SQLiteResourceRegistry`. Cobrem migração S01/S02; CRUD HTTP com Superadmin e CSRF; vários alojamentos no mesmo servidor; hosting direto em servidor, VM e container; vários sites por alojamento; associações subset; isolamento e revogação sem afetar outras contas; falha e recuperação de relações Registry para alojamento e site; persistência. `compileall`, `pip check`, validação do entry point/factory/manifesto na wheel e `git diff --check` passaram.

O Atlas não fornece ainda seletor de contas diferente da capability administrativa oficial; o plugin consome `core.account_directory` e não mantém cópia local. A navegação SDK suporta `roles: ["superadmin"]`. O parâmetro de rota usa `hosting_key`, porque o guard Core reserva `hosting_id` para contexto próprio do host. Não foi adicionada autorização própria.

Não há integração de runtime com Domainer. Para uma eventual importação one-off futura, manter UUIDs do Servers Manager e preparar um mapeamento explícito por sistema de origem e IDs legados, sem sincronização contínua.

## Estado DEV e próximos passos Atlas

Não foi feito smoke test no Dashboard DEV nem publicação no Registry do DEV: instalação/ativação dependem do fluxo oficial e do catálogo privado sob responsabilidade do Atlas. O agente Atlas pode instalar a wheel acima e validar a integração real usando contas/associações sintéticas já aprovadas pelo host. Não se deve reutilizar inventário de cliente como dado de teste.

Após atualizar a distribuição aprovada para 1.2.0, verificar o hash, instalar pelo Plugin Manager, ativar e recompor o Core pelo fluxo DEV. Validar `/dashboard/servers-manager`, criação de alojamento em servidor/VM/container, site, edição e revogação no Registry para contas sintéticas; confirmar que a remoção da associação em uma conta não revoga a outra.
