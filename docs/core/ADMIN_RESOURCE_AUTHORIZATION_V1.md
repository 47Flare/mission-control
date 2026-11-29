# Core Resource Authorization v1

> **Estado de versão:** esta nota preserva decisões e testes do snapshot `atlas-mc-core-baseline-01-7e85f93`. Releases Core e SQL Manager posteriores foram reportadas; para o estado/runtime atual, consulte [`../ECOSYSTEM_GUIDE.md`](../ECOSYSTEM_GUIDE.md) e confirme a composição. O contrato abaixo continua a descrever as fronteiras de segurança, mas exemplos de versão/política não são um inventário operacional.

**Versão:** `1.0.0` (`core.contracts.RESOURCE_AUTHORIZATION_CONTRACT_VERSION`).

**Core API:** `1.1.0`.
**Application Gateway Authorization:** `1.2.0`.

## Objetivo e fronteira

`core.resource_authorization` permite a um plugin aprovado executar uma operação administrativa sobre um recurso de uma conta cliente selecionada, sem criar uma sessão de cliente ou imitar a identidade do cliente. O Core deriva a identidade Superadmin da sessão HTTP atual. A conta selecionada, por si só, não autoriza uma operação: o host exige autorização administrativa Core, política host-owned explícita, associação de serviço ativa e recurso ativo do Resource Registry, pertencentes ao mesmo plugin/conta/serviço.

O contrato foi inicialmente mapeado no host para SQL Manager (`sql-manager` / `sql-manager.sql` / `database`). O texto original refletia SQL Manager 0.7.14 e antecede as versões posteriores com integração administrativa. A operação real continua dependente de versão compatível, aprovação da distribuição/port key e política Gateway host-owned; confirma estas três condições em cada release.

## Capability e interface

O manifesto aprovado pelo host deve declarar `core.resource_authorization` em `port_keys`, as permissões de operação necessárias, o serviço e o tipo de recurso. Plugin Manager só injeta uma facade vinculada ao ID do plugin e às declarações do manifesto. A facade não expõe identidade, contexto, store Core, IDs de serviço resolvidos, nem métodos para conceder scopes fora da política host.

```python
grant = context.services.plugin_ports["core.resource_authorization"].authorize(
    account_id=selected_account_id,
    service_key="sql-manager.sql",
    resource_type="database",
    resource_id=database_resource_id,
    operation="manage",
    ttl_seconds=60,
)

allowed = context.services.plugin_ports["core.resource_authorization"].revalidate(
    grant.authorization_ref,
    operation="manage",
    resource_id=database_resource_id,
)
context.services.plugin_ports["core.resource_authorization"].revoke(
    grant.authorization_ref
)
```

O pedido tem de ocorrer numa rota normal do plugin autenticada pelo Core e protegida por CSRF para métodos de escrita. `authorize` aceita apenas Superadmin autenticado e confere que o método HTTP está previsto pela política host-owned. A resposta inclui referência opaca aleatória, expiração, operação e permissão; a referência não deve aparecer em URLs, browser storage, logs, HTML público ou auditoria.

## Mapeamento SQL Manager suportado pelo Core

No snapshot que originou esta secção, a política `instance/application-gateway.json` não declarava `admin_operation` nos targets SQL e o SQL Manager era 0.7.14. Missões posteriores reportaram publicação do suporte administrativo Gateway e atualizações do SQL Manager; não interpretes a frase antiga como estado atual. Confirma a política efetivamente carregada, a aprovação da distribuição e a versão/composição antes de testar. O host mantém responsabilidade por não ativar grants/tarefas fora das regras desta secção.

| Operação | Permissões declaradas requeridas | Emissão (CSRF) | Métodos Gateway | Gateway target |
|---|---|---|---|---|
| `view` | `sql-manager:view` | POST | GET, HEAD | `sql-manager.database` |
| `manage` | `sql-manager:manage` | POST | — | — |
| `delete` | `sql-manager:delete` | POST | — | — |
| `sql-write` | `sql-manager:view`, `sql-manager:sql-write` | POST | GET, HEAD, POST | `sql-manager.database.write` |

Estes valores descrevem o contrato que o Core aceita; não significam que a política operacional os tenha ativado. Quando configurados pelo host, não são entrada do browser ou do plugin. Antes da utilização, a distribuição tem de declarar as mesmas permissões/serviço/tipo; falta ou divergência falha fechadamente. A autoridade administrativa-base é `admin:resources:authorize`, avaliada pelo serviço de autorização Core com o `ClientContext` resolvido pelo host. Não se gera qualquer grant SQL global; privilégios efetivos no MariaDB continuam sob responsabilidade do provider/broker e do plugin.

## Ciclo de vida e revalidação

- Cada referência é ligada ao subject Superadmin, binding e versão da sessão, conta, plugin, serviço resolvido, tipo/ID do recurso, operação, permissão e target Gateway opcional.
- TTL é limitado pela política host-owned (60 segundos por omissão; no máximo 900 segundos no mapeamento SQL atual).
- `revalidate` confere sessão atual (incluindo versão), expiração, revogação, composição/plugin ativo, todas as permissões do manifesto, conta e associação de serviço ativa e o estado/proprietário exato do recurso no Registry. A autorização Core `admin:resources:authorize` é reavaliada contra a identidade Superadmin ativa no store canónico; não é criada uma sessão browser para pedidos mTLS.
- Cada chamada a `revalidate` continua a devolver apenas `bool` ao plugin e produz auditoria Core com hashes de ator/conta/recurso e um código fixo `reason`. Os códigos distinguem ausência/inatividade de identidade, mismatch de sessão, conta/contexto, recurso, operação/permissão, revogação/expiração, plugin, associação/estado do serviço e indisponibilidade do estado host. Referências opacas, IDs em claro e texto de exceções nunca são incluídos.
- Logout, invalidação/troca da sessão ou mudança de conta revogam as autorizações dessa sessão. O plugin pode revogar a referência explicitamente. Revogação da associação, conta, plugin, permissão ou recurso torna a próxima verificação negativa.
- O Gateway mantém uma referência lateral ao grant e executa revalidação host-owned em cada pedido, incluindo exchange e redemption de recibos broker. Handoff é de utilização única e sessão do Gateway permanece ligada à sessão Core. Superadmin sem `admin_operation` compatível e referência válida é recusado; o papel Superadmin por si só nunca satisfaz uma permissão de plugin.

Para pedidos broker Superadmin, Gateway v1.2 adiciona claims explícitos `actor_role=superadmin`, `authorization_mode=admin_scoped` e `operation`. O shape de cliente mantém-se inalterado. O SQL Manager 0.7.15 rejeita claims desconhecidos; a compatibilidade broker exige versão coordenada do plugin antes de ativar este caminho.

## Auditoria e armazenamento

O Core persiste grants/revogações numa SQLite host-owned privada com modo `0600`. A referência é guardada apenas como SHA-256. A tabela local de auditoria mantém hashes do ator/conta/recurso e os campos allowlisted plugin, serviço, tipo, operação, permissão, resultado e reason. O Core `AuditSink` recebe também eventos `resource_authorization.allowed`, `.denied` e `.revoked`, usando hashes em vez de identificadores ou segredos. Indisponibilidade do sink falha fechadamente.

Nunca registar referências, cookies, tokens, credenciais SQL, corpos de pedidos ou queries. A autorização administrativa não concede acesso a bases internas do Core ou de outros plugins.

## Falhas sanitizadas

Exemplos de códigos de recusa: `superadmin_session_required`, `admin_authorization_denied`, `account_context_invalid`, `plugin_unavailable`, `permission_not_declared`, `service_association_unavailable`, `service_unavailable`, `resource_unavailable`, `operation_not_approved` e `authorization_unavailable`. O plugin deve apresentar erro genérico ao utilizador e não converter uma recusa numa sessão de cliente.

## Ativação e compatibilidade

A capability não é ativada só por existir no Core. São ainda necessários: port key na allowlist privada e no manifesto verificado da distribuição, composição ativa, política Gateway com `admin_operation` e `required_permissions`, e uma versão do plugin que usa a facade. Não alterar a composição/allowlist SQL Manager nem autorizar um target real sem rever a wheel, configurar a política privada e executar testes sintéticos A/B. O host mantém todas as decisões de política e o plugin não pode selecionar upstream ou permissões.

## Testes desta branch

`tests/test_resource_authorization.py` cobre sessão/identidade, método, âmbito conta/recurso/operação, expiração, serviço revogado, logout, hashing de auditoria e mapeamento de target. `tests/test_application_gateway.py` cobre negação role-only, grant Superadmin explícito, revalidação em cada request, revogação e resource binding. Testes sintéticos não demonstram operação real no SQL Manager ou phpMyAdmin.
