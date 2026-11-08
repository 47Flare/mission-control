# Filer G34-F — mapa de dependências e ponte legada

## Fronteiras

| Componente | Dependências | Fronteira e estado |
|---|---|---|
| `filer_plugin/__init__.py` | Manifesto, `FileServiceUnavailable`, adaptadores e rotas Filer | Factory lazy e lifecycle Core 1.1.0; staging por `PluginContext`; adapter opcional e fechado por omissão. |
| `filer_plugin/api.py` | `FileAccessContext`; interfaces injetadas `identity`, `authorization`, `client_context`, `hosting_context`, `delegation` | `CoreFileAPIv1` é um Protocol estreito do módulo, não um registry ou motor paralelo. Core resolve identidade, grants, alojamento e delegação. |
| `filer_plugin/routes.py` | `CoreFileAPIv1`, `FileReadService`/slot, `file_paths`, Flask | Toda a navegação/leitura e renderização comum vive aqui; revalida autorização antes de devolver o resultado. Não importa `auth`, `clients`, `hosting` nem outros plugins. |
| `file_manager.py` | `clients`, `hosting` e contratos Filer | Fachada de compatibilidade transitória. Adapta as funções atuais de sessão/permissão/associação para `CoreFileAPIv1` e preserva `file_manager.*` endpoints utilizados por `auth.py` CSP. Não contém cópia das rotas nem do motor. |
| `file_service.py`, `file_transport.py`, `file_agent_runtime.py`, `agent.py`, `reviewed_read.py`, `file_paths.py`, `nonce_guard.py`, `file_audit.py` | Bibliotecas Filer entre si e APIs Python/Flask/SQLite/HTTP declaradas | Motor e contratos são locais ao Filer; transporte HMAC v2, nonce persistente, leitura apenas e auditoria permanecem. Importar UI não inicia agente nem toca no filesystem. |
| `auth.py` | Importa e regista `file_manager.bp`; CSP reconhece `file_manager.admin_content` e `file_manager.client_content` | Consumidor legado externo. Não foi alterado; a remoção da ponte exige mudança coordenada do composition root pelo Core/Inter. |
| Outros plugins | Nenhum import/callback identificado | Sem dependências obrigatórias ou imports cruzados. |

## Callbacks e autorização

O plugin Core chama apenas portas públicas de `CoreServices`: identidade autenticada, AuthorizationService com `files:view`, resolvers server-side de cliente/alojamento e revalidação de delegação. `CoreServicesFileAuthorization` implementa `CoreFileAPIv1`; rotas recebem esse contrato e não acedem ao Core por imports internos exceto a criação lazy do `AuthorizationRequest` normativo.

A ponte legacy chama `clients.admin_required`, `clients.require_client_module('files', 'view')`, `clients.current_account_context`, consultas de associação e `hosting.get_item`. IDs da rota não constituem autorização. A autorização é repetida após cada listagem/leitura. O serviço de leitura só vem da configuração explícita `FILES_READ_SERVICE` ou `FILES_READ_ADAPTER`; ausente, devolve indisponível. Não há fallback de protocolo antigo.

## Fachadas e cutover

`file_manager.py` é mantido porque o `auth.py` atual o importa diretamente. A fachada conserva os nomes e caminhos legados e delega a UI para `filer_plugin.routes`. A ponte é compatibilidade temporária, não a integração do Plugin Manager. Ao migrar o composition root, o host deve registar somente o plugin Filer via fonte confiável/lazy `PluginSource` e remover o `file_manager.bp` legado na mesma alteração coordenada, evitando rotas duplicadas. Esta worktree não altera `auth.py` nem o Core.

`CoreFileAPIv1` nomeia apenas o contrato estreito de autorização/revalidação/label consumido pelas rotas. Não restaura `PluginRegistryAPIv1`, `register(registry)` ou lifecycle próprio: manifesto, staging, permissão e lifecycle continuam os do Core 1.1.0.

## Linux concorrência

Esta execução ocorreu num host Windows. Não se reporta validação Linux. A execução SSH administrativa anteriormente tentada para node1 foi negada pelo ambiente (`Network error: Permission denied`); não se tentou contornar o bloqueio. Procedimento limitado ao CT de laboratório 100, quando o commit estiver staged em `/root/filer-g34-lab`:

```sh
# Executar no node1; confirmar que o CT é o laboratório autorizado.
pct status 100
pct exec 100 -- sh -lc 'cd /root/filer-g34-lab && git status --short --branch && git rev-parse HEAD && python3 tests/linux_integration/run_lab.py'
```

Antes da execução, verificar que o `HEAD` reportado é o SHA revisto e que o checkout está limpo. O runner deve criar apenas recursos sintéticos e temporários. Não executar contra outros CTs ou árvores reais. Uma execução Windows das barreiras do harness não substitui esta validação.
