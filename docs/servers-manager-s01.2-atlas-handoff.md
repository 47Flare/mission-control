# Servers Manager S01.2 — handoff para instalação Atlas DEV

Data: 2026-11-14
Branch: `feature/servers-manager`
Commit final: `0839ecb8d00c48cfa42fbc204a20a9c10b122527` (pushed; igual a origin). A implementação está em `servers_manager/__init__.py`; `create_plugin()` é a factory exportada. Não é necessário `servers_manager/plugin.py`.
Base de contratos: branch `feature/atlas-admin-plugin-contracts`, commit `c833ac3`; release DEV `atlas-admin-plugin-contracts-2870073`, Core API 1.1.0 / Plugin Contract v1.0 / Resource Registry v1.

## Wheel aprovada para revisão

- Distribuição: `47flare-servers-manager-plugin` versão `1.0.0`.
- Artefacto: `C:\Users\Montas\Documents\47flare\worktrees\artifacts\servers-manager-s01_2\47flare_servers_manager_plugin-1.0.0-py3-none-any.whl`.
- SHA-256: `be999fb180784d952295247650d28b2e637dd0dc049a65b9d80dbb0c960a7632`.
- Verificação do artefacto contra o commit final: bytes de `servers_manager/__init__.py`, `servers_manager/store.py` e `servers_manager/manifest.json` dentro da wheel coincidem com os mesmos ficheiros em `0839ecb8d00c48cfa42fbc204a20a9c10b122527`.
- Verificação em venv limpa: instalada com `--no-index --no-deps`; Flask 2.2.5 e dependências vieram da wheelhouse local. `importlib.metadata.entry_points(group="47flare.core.plugins")` carregou `servers_manager:create_plugin`; a factory devolveu `ServersManagerPlugin`; manifesto `servers-manager` versão `1.0.0` carregado; `pip check` limpo.
- Entry point: grupo `47flare.core.plugins`, nome `servers-manager`, valor `servers_manager:create_plugin`.
- Manifesto: `servers_manager/manifest.json`.
- Módulo: `servers_manager`.
- `permissions`: `[]` (as rotas usam `core:authenticated`; o backend do Core e o plugin exigem Superadmin).
- `services`: `servers-manager.inventory`.
- Navegação: `servers-manager.home`, `/servers-manager`, `roles: ["superadmin"]`.
- Resource Registry: tipo `server`, metadata allowlisted `name`, `server_type`, `environment`.
- Host `port_keys`: `core.account_context`, `core.account_directory`.
- Resource read scopes: vazios. `initialize_on_startup`: `true` (inicialização prepara store/audit; operações context-scoped de Registry são adiadas para pedido Superadmin).

## Entrada exata para catálogo privado host-owned

Adicionar ao array `plugins` de `/opt/47flare-core-standalone/instance/plugins.json`, formato 1:

```json
{
  "name": "servers-manager",
  "distribution_name": "47flare-servers-manager-plugin",
  "entry_point_name": "servers-manager",
  "entry_point_value": "servers_manager:create_plugin",
  "module_name": "servers_manager",
  "manifest_path": "servers_manager/manifest.json",
  "port_keys": ["core.account_context", "core.account_directory"],
  "initialize_on_startup": true
}
```

O catálogo é privado e não foi alterado nesta missão. O Plugin Manager não instala wheels; a alteração acima só deve ser aplicada pelo agente/operador Atlas responsável, no fluxo host-owned.

## Pré-requisito das associações de serviço

No catálogo de serviços Atlas tem de existir um registo ativo com chave declarativa `servers-manager.inventory`, `plugin_id=servers-manager`. Para cada conta usada no smoke test, precisa de uma associação ativa desse serviço. O Registry devolve o ID concreto da associação por `resources.resolve_service_id("servers-manager.inventory", context=account_context)` e só esse ID é passado a `register`; a chave declarativa não é um `service_id`. Resolver não provisiona associações. Não associar a contas reais para o smoke test; criar contas/serviço de teste pelo mecanismo administrativo Atlas autorizado e removê-las conforme política de retenção.

## Sequência de instalação e ativação

1. Rever o conteúdo da wheel e confirmar o SHA-256 acima no artefacto transferido.
2. Fazer aquisição/aprovação offline. Instalar na venv do serviço com `pip install --no-index --no-deps <wheel>`.
3. Acrescentar a entrada aprovada ao catálogo privado, sem a expor ao browser.
4. Manter inicialmente o plugin desativado; confirmar que o Plugin Manager reconhece a distribuição, versão e compatibilidade.
5. Superadmin ativa `servers-manager` na página `/dashboard/admin/plugins` (CSRF e autorização do host).
6. Reiniciar/recompor o Core pelo procedimento oficial de DEV para materializar o estado desejado.
7. Criar previamente serviço e associações de teste. Abrir `https://47flare.com/dashboard/servers-manager` (base publicada do Dashboard DEV) com Superadmin; validar create/edit, multiselect, remoção de associação e atualização da mesma referência Registry. Arquivar e confirmar `status=revoked` para cada associação afetada.
8. Com identidade cliente sem privilégios, confirmar menu ausente, GET 403 e POST 403/CSRF; confirmar `/core/health` e estado aplicado do plugin.

## Resultado S01.2 nesta worktree

- 23 testes do plugin passaram contra `AdministrationStore`, `SuperadminAccountDirectory`, `SuperadminAccountContextResolver` e `SQLiteResourceRegistry` da revisão oficial Atlas citada. Cobrem ID de associação real, rejeição da chave declarativa, serviço/conta não associados, isolamento entre contas, publicação idempotente/atualização/revogação, seletor autorizado, negação cliente, Superadmin, CSRF e falha fechada sem capability.
- `git diff --check` passou; build offline com setuptools 84.2.1 e wheel 0.48.0 concluído.
- Não houve instalação DEV nem smoke test no Dashboard/Registry publicado nesta missão: requer escrita host-owned da wheel e catálogo, ativação e recomposição. Não foi feita alteração ao Core nem ao catálogo. Até estes passos ocorrerem, publicação real permanece não comprovada.
- A ausência de `servers_manager/plugin.py` não é um defeito: o entry point aponta para o módulo package `servers_manager`, e a wheel contém `servers_manager/__init__.py` com `create_plugin()`.
