# Handoff Atlas — Servers Manager 1.5.0

## Artefact

- Plugin: `servers-manager`.
- Distribution: `47flare-servers-manager-plugin==1.5.0`.
- Wheel: `47flare_servers_manager_plugin-1.5.0-py3-none-any.whl` (entregue em `worktrees/artifacts/servers-manager-s05/`).
- SHA-256: `f6d06f9bfdacdbc0fde0a0a9c72a8c5084c734d38ac8ee8d0fac46cd6e61a772`.
- Entry point: `47flare.core.plugins`, `servers-manager = servers_manager:create_plugin`.
- Manifesto: Plugin Contract v1.0 / Core API 1.1.0 / Resource Registry v1; 8 tipos e 20 relações existentes.
- Serviço do fornecedor: manter a associação `servers-manager.inventory` ativa em cada conta cujos recursos devem ser publicados.
- Portas host consumidas: `core.account_directory`, `core.account_context`, auditoria Core e `context.resources`; manter configuração `servers-manager.database_path` opcional.
- Sem permissões novas ou scopes de leitura do consumidor. Administração continua Superadmin-only. Os scopes de leitura Registry são aprovados no host para cada plugin consumidor.

## Atualização pelo host

Usar exclusivamente o fluxo host-owned do Plugin Manager e a entrada de catálogo já aprovada para `servers-manager`. Atualizar Desired para 1.5.0 com o artefacto e hash acima, aplicar e ativar pelo procedimento normal. A instalação mantém SQLite schema 5; esta versão não contém migrações. Preservar as associações de serviço `servers-manager.inventory` e as permissões/scopes existentes aprovados pelo host. Não são necessários novos tipos Registry nem alterações ao Core/catálogo privado para esta versão.

Após aplicar, confirmar `Desired = Applied = Current Active = 1.5.0`, abrir `/servers-manager`, validar resumo/filtros/detalhes PT/EN e confirmar filas de sincronização sem pendências. Este handoff não afirma que a instalação DEV foi executada.

## Validação de pacote

Instalação em venv limpa, `pip check`, carregamento de `entry_points(group="47flare.core.plugins")`, factory `ServersManagerPlugin`, leitura do manifesto e parse pelo SDK oficial passaram. O conteúdo Python/manifesto da wheel coincide byte-a-byte com o checkout. Testes: 42 aprovados.
