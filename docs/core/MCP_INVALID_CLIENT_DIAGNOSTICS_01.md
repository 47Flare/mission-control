# MC-MCP-INVALID-CLIENT-DIAGNOSTICS-01

**Estado:** correção candidata local; promoção DEV bloqueada pela saúde do worker.
**Base:** release `atlas-accounting-multiservice-01-e6f7870`, commit `e6f7870708ec1acea70fda238c00b622dfc8f4c2`.

## Diagnóstico OAuth

O registo Core consultado em 2026-11-30 às 10:18:55 UTC continha `InvalidClientError`, mas a implementação ativa só escrevia a classe da exceção, sem correlation ID nem resultado do lookup. Por isso, os logs históricos não distinguem um client id ausente, revogado/inativo ou expirado; não atribuímos uma dessas causas à tentativa real sem prova.

O fluxo no código e6 usa `OAuthStore.client` como `query_client` de Authlib. O método devolve um cliente apenas quando existe uma linha `oauth_clients` ativa; quando não existe cliente ativo, Authlib rejeita a autorização como `InvalidClientError` / `invalid_client`, antes do consentimento. O Core não deve reativar esses IDs: o cliente externo tem de descartar estado DCR antigo e criar um registo novo pela rota RFC 7591.

Esta candidata gera um `X-47Flare-Correlation-ID` aleatório por pedido OAuth e liga o client lookup à resposta de consentimento/tokens e à auditoria. Regista somente reason-codes allowlisted (`oauth_client_not_registered`, `oauth_client_revoked`, `oauth_client_expired`, `oauth_client_id_invalid`, `oauth_client_authentication_failed`) e um hash SHA-256 do client id. Não regista client id, redirect, query, state, cookies, tokens, code, verifier ou texto de exceção.

O teste `test_revoked_dcr_client_reuse_is_diagnosed_and_fresh_registration_works` reproduz DCR → persistência após reabertura do store → revogação pela rota administrativa → autorização recusada com `InvalidClientError`/`invalid_client` e `oauth_client_revoked` sob o mesmo correlation ID → novo DCR → consentimento → resposta `iss` → troca de code/PKCE com sucesso. Esta é uma reprodução controlada, não prova do estado do cliente na tentativa real DEV.

## Diagnóstico de saúde Core/worker

Na verificação read-only, a release `atlas-accounting-multiservice-01-e6f7870` continua ativa; Core e Gateway Host/Proxy estavam ativos e os healthchecks públicos responderam 200. O estado oficial do Plugin Manager mostrava oito plugins `Desired=Applied=true`; Accounting Manager estava `false/false`.

Os logs sanitizados mostraram `plugin_composition_mismatch plugin=accounting-manager state=failed diagnostic=initialization_failed`, seguido por `RuntimeError: worker_composition_not_applied`. O guard do worker em e6 compara a composição de forma mais restritiva do que o host web: o host grava qualquer estado não `enabled`/`missing` como `disabled`, mas o worker também rejeita `failed` mesmo quando o plugin está desativado e Applied=false. A alteração candidata faz o worker usar a mesma normalização; um plugin com Desired=true continua a falhar fechado se não estiver realmente `enabled`.

Depois de confirmar que não havia jobs ou locks operacionais em curso, foi feita uma tentativa autorizada de iniciar o worker. O serviço voltou a falhar e permanece `failed`; não foram feitas novas tentativas. O procedimento oficial de promoção exige Core, Gateway e worker saudáveis antes de criar backup ou trocar a release, logo a promoção foi corretamente bloqueada. Não alterámos as SQLite, estados Desired/Applied ou ficheiros do runtime.

## Validação local

- `tests/test_core_external_oauth.py`: 25 testes, 24 aprovados e 1 skip porque a dependência MCP SDK opcional não está neste ambiente.
- `tests/test_core_plugin_scheduler.py`: 13/13 aprovados, incluindo estado `failed` para plugin inativo e recusa de plugin desejado que falha ativação.
- `py_compile` dos módulos alterados e `git diff --check`: aprovados.

## E2E e cleanup pendentes

O agente MCP confirmou que não conserva cache/configuração DCR reutilizável e aguardará um cliente/contexto limpo. Não foi feito novo DCR nem login externo depois da falha; a causa específica do client id na tentativa DEV fica pendente até a nova transação ser correlacionada.

Não criámos clientes OAuth no DEV. A limpeza de clientes de validação deve ser feita pela página protegida `/dashboard/admin/core/mcp-oauth-test-clients`, que revoga os clientes e grants, mantendo tombstones para auditoria. O agente MCP informou que o client da tentativa anterior foi revogado, mas o cleanup atual e o teste externo pós-revogação 401 ainda carecem de confirmação.

## Próximo passo de publicação

Aplicar o ajuste de normalização do worker e os diagnósticos OAuth por overlay Core seletivo através de MC-DEVOPS-CORE-01, apenas depois de a infraestrutura host-owned restaurar o worker e o preflight voltar a aceitar a composição. Não contornar `services_not_active`, não substituir `current` manualmente e não reiniciar serviços por fora do promotor. Após a publicação, fazer uma única transação com DCR fresco, recolher correlation ID/razão sanitizada e concluir o cliente MCP E2E, isolamento e revogação antes de declarar a missão concluída.
