# Administração de infraestrutura por conta

## Disponibilidade e âmbito

Esta página é uma vista administrativa do Core sobre o Resource Registry v1. É servida em `GET /dashboard/admin/core/accounts/<account_id>/infrastructure`, depois da autenticação Superadmin e da autorização `admin:core`. Cada pedido valida a conta no store administrativo e consulta apenas linhas do Registry com esse `account_id`. Respostas têm `Cache-Control: no-store` e `Referrer-Policy: no-referrer`.

A página projeta recursos e relações já registados no Registry. Não lê as stores dos plugins, não mostra `external_ref` nem a metadata bruta, e não provisiona nem executa operações remotas. Para apresentação, utiliza somente um rótulo curto obtido de campos declarativos comuns (`name`, `label`, `display_name`, `fqdn`, `domain`), rejeitando URLs, caminhos e valores com marcadores de credenciais. O serviço é resolvido por uma projeção Core sem referência de ligação. Relações cujos extremos não pertencem à conta são omitidas.

## Autoridade para alterações

Resource Registry v1 permite ao plugin fornecedor registar/atualizar o seu recurso e as relações declaradas que partem desse recurso. A leitura de recursos/relations continua filtrada pelo Core e pelos scopes do host para plugins consumidores. Não existe um contrato genérico para o Core criar/alterar relações que pertencem a outro provider. Por isso, a página é de leitura e liga a navegação de plugins ativos que o utilizador esteja autorizado a abrir. Criar um recurso, associá-lo a uma conta ou mudar uma relação continua a ser uma operação do plugin proprietário e só é apresentada como disponível quando esse plugin a oferece.

O Registry v1 não enumera globalmente recursos não associados a uma conta. A vista não tenta descobrir recursos órfãos em stores de plugins nem os simula. O estado operacional é o estado conhecido do Registry combinado com a disponibilidade do provider e do serviço Core; não prova que o serviço remoto esteja saudável.

## Contratos e limites

- **Estável:** Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1 (`context.resources`) conforme `PLUGIN_RESOURCE_DISCOVERY.md`.
- **Host interno:** `SQLiteResourceRegistry.admin_account_snapshot(account_id)` é uma projeção somente de leitura para rotas administrativas protegidas. Não integra o SDK nem é injetado nos plugins.
- **Não disponível:** API REST pública de listagem, associação administrativa genérica entre providers, catálogo global de recursos órfãos e execução de ações comuns. A extensão de ações da Kiki continua experimental.
- **Sem alteração:** o modelo de autorização por utilizador continua no Core; consultar a vista não concede acesso aos recursos.

## Testes

`tests/test_core_resource_registry.py` e `tests/test_core2_phase_b.py` cobrem projeção multi-tenant e de relações, ausência de referências/metadata cruas, nomes de apresentação sanitizados, autorização Superadmin, recusa de sessões cliente/anónimas, conta inexistente, estado vazio e navegação autorizada.
