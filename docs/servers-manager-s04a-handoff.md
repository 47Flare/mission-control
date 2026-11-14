# Servers Manager S04A — handoff de integração

## Artefacto

- Plugin/distribuição: `servers-manager` / `47flare-servers-manager-plugin`.
- Versão: `1.3.0`.
- Wheel: `C:\Users\Montas\Documents\47flare\worktrees\artifacts\servers-manager-s04a\47flare_servers_manager_plugin-1.3.0-py3-none-any.whl`.
- SHA-256: `7e3fe918e7d2702d201bb76dc9e8f08e353226e2067a7c89787ddcae29199e4f`.
- Entry point: `servers-manager = servers_manager:create_plugin`.
- Branch fonte: `feature/servers-manager`.

## Contratos de catálogo, serviço e Registry

O manifesto usa o serviço declarativo existente `servers-manager.inventory`. A instalação deve associar/autorizar esse serviço às contas através do catálogo e fluxo normais do Plugin Manager. O plugin resolve por conta o identificador real da associação ativa via `context.resources.resolve_service_id`; não usa o identificador declarativo como `service_id`.

Novo tipo Registry v1: `directory`, com metadados allowlisted `name`, `directory_type`, `environment` e `status`. O caminho absoluto, notas e identificadores externos não são enviados ao Registry.

Relações declaradas pelo provider `servers-manager`:

- `servers-manager.server.has_directory` — server → directory.
- `servers-manager.virtual_machine.has_directory` — virtual_machine → directory.
- `servers-manager.container.has_directory` — container → directory.
- `servers-manager.hosting.has_directory` — hosting → directory.
- `servers-manager.site.uses_directory` — site → directory.
- `servers-manager.site.document_root` — site → directory.

O manifesto mantém a navegação declarativa `roles: ["superadmin"]`; handlers chamam `_identity` no backend e POST usam o CSRF fornecido pelo Core. O plugin não implementa autorização própria.

## Validação desta entrega

37 testes passaram, incluindo publicação de `directory` e das quatro relações aplicáveis através do `SQLiteResourceRegistry` real, isolamento por conta, revogação de site/diretório, UI com CSRF e rejeição HTTP de utilizadores sem privilégios. A wheel foi instalada numa venv sem dependências herdadas, `pip check` passou, `importlib.metadata.entry_points()` carregou o entry point e a factory devolveu `ServersManagerPlugin`. `manifest.json` carregou como versão 1.3.0 com seis tipos e 15 relações. Os ficheiros `__init__.py`, `store.py` e `manifest.json` dentro da wheel coincidem byte a byte com a worktree.

## Limite Atlas/Filer/SFTP

Não foi encontrado nos contratos consultados do SDK/Registry v1 um contrato de leitura partilhada e autorizada do caminho privado por Filer ou SFTP Manager. A S04A guarda e apresenta o caminho apenas no inventário administrativo; não consulta o filesystem, não o publica no Registry e não adiciona integração a Filer/SFTP. Uma futura leitura do caminho exige contrato de capability/authorization aprovado pelo Atlas. Não foi pedida nem executada instalação no DEV nesta missão.
