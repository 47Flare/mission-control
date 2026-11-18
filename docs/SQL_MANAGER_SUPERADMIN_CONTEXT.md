# SQL Manager — contexto Superadmin (0.6.3)

## Contratos utilizados

- Plugin Contract v1.0 / Core API 1.1.0.
- Resource Registry v1 e Administrative Read Context v1.
- Plugin Host Capabilities v1: `core.account_context` e `core.account_directory`.
- Service Entitlements com contexto administrativo.

As assinaturas do Registry usadas são `discover(resource_type, *, permission, context=None)`,
`get(resource_id, *, permission, context=None)`, `related(resource_id, relation_type, *, permission, context=None)` e
`discover_services(resource_type, *, permission, context=None)`. `own_services` e `resolve_service_id` recebem
`permission` e `context` opcionais; a consulta a entitlements usa
`limits_for_service(service_key, *, permission, context=None)`. O contexto é resolvido de novo através de
`core.account_context(account_id)` para cada pedido e nunca é guardado pelo plugin.

## Comportamento

Clientes mantêm o caminho existente sem `context=`. Para Superadmin, o seletor lista contas ativas através de
`core.account_directory.list_active()`, resolve a conta escolhida pelo Core, confirma a associação ativa
`sql-manager.sql`, e usa o contexto validado em consultas de serviço, entitlements e leituras do Registry.
O identificador recebido do browser é só uma chave de resolução; nunca prova autorização. A conta e o contexto
são validados novamente a cada pedido e a seleção A/B não é persistida.

O Superadmin pode consultar recursos `database` em `/sql-manager/api/admin/databases?account_id=<id>`.
Cada linha fica limitada à conta escolhida pelo Core e aos scopes que o host aprovou. Antes de uma operação SQL,
o plugin continua a validar a pertença ao serviço, servidor e recurso.

## Limite de autorização

Administrative Read Context v1 só permite `discover`, `get`, `related` e `discover_services`; não permite
`register`, `update`, `invalidate`, `relate` ou `unrelate`. Por isso, o SQL Manager não reconcilia metadados
nem executa escrita SQL em nome de Superadmin através deste caminho. Rotas de mutação devolvem 403 antes de
aceder à porta SQL. A gestão operacional continua a exigir uma sessão cliente com as permissões SQL normais.

Não se infere acesso ao SQL a partir de `admin:accounts:view`, nem se substitui o modelo de autorização SQL.

## Aprovação do host

Adicionar, na allowlist privada da fonte `sql-manager`, sem alterar o manifesto para tentar autoaprovar:

```json
{
  "port_keys": [
    "sql-manager.sql",
    "core.service_entitlements",
    "core.account_context",
    "core.account_directory"
  ],
  "resource_read_types": ["database"],
  "resource_read_relations": []
}
```

Sem `core.account_context`, `core.account_directory`, o scope `database`, o serviço ativo ou autorização
`admin:accounts:view`, a consulta administrativa falha fechadamente. A extensão administrativa de leitura não
concede autorização de escrita no Registry nem operações MariaDB.

## Validação da versão 0.6.2 (histórico)

- Suite SQL Manager: 43 testes passaram, incluindo rotas, autorização, CSRF, lifecycle, isolamento, seleção de servidor,
  entitlements, MariaDB sintético e transporte SSH.
- Core da branch `feature/atlas-resource-registry-admin-context`: 26 testes de Resource Registry, contexto de conta e
  Service Entitlements passaram.
- A wheel foi instalada no ambiente virtual de teste e aceite pelo resolver oficial (`core_plugin_sources` e
  `resolve_installed_plugin`), com ID, versão, entry point e manifesto verificados.
- Artefacto: `47flare_sql_manager_plugin-0.6.2-py3-none-any.whl`; SHA-256
  `4607601e1d02e16489384e543caf81a8bf50fffef881d9e2dd7529cdf415ae94`.
- A validação Superadmin cobre contas A/B, troca de seleção, entitlement contextual e revogação do contexto.
- Nenhuma instalação ou ativação foi feita no Atlas DEV.

## Correções de interface (0.6.3)

- A criação de utilizadores guarda a referência ao formulário antes do pedido assíncrono; o reset já não depende de `event.currentTarget` depois do `await`.
- A eliminação de bases e utilizadores usa um diálogo nativo HTML `<dialog>` com confirmação pelo nome exato. Cancelar ou falhar a abertura do diálogo não envia pedidos SQL.
- A rota de eliminação de utilizadores valida o identificador e exige `confirm_username` igual ao nome alvo antes de aceder ao provider. CSRF e a permissão `sql-manager:delete` continuam obrigatórios.
- Regressão: 43 testes Python e 4 testes JavaScript passaram. O harness Python foi executado contra o Core administrativo extraído no diretório do teste; executar diretamente da raiz seleciona o Core antigo e falha a inicialização do fixture.
- A limpeza A/B de CT 47003 permanece pendente: a sessão de browser disponível não está autenticada e o acesso SQL de gestão a partir do node1 foi recusado pelo MariaDB por origem não autorizada. Nenhum grant foi ampliado e nenhum recurso foi eliminado.

Artefacto 0.6.3: `47flare_sql_manager_plugin-0.6.3-py3-none-any.whl`; SHA-256
`6f2d7bbbd258b64f8164626e3459f11696e2fa10e47c3bd4ac9eebfc431c0c17`.
O resolver oficial do Plugin Manager aceitou a wheel instalada, verificou a rota sem provider e o lifecycle desativado. Não foi instalada no runtime DEV.
