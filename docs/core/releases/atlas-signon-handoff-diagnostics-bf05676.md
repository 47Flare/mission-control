# Atlas SQL Signon — diagnóstico do handoff 400

## Publicação DEV

- Release: `atlas-signon-handoff-diagnostics-bf05676`
- Código: commit `bf056761ecf1388cfe69bac4346f38f4defed9eb`, branch `atlas/signon-400-diagnosis-20261120`
- Base preservada: `atlas-sql-signon-csp-b12709c`
- CT alterado: apenas CT 47000
- Módulo publicado: `core/application_gateway.py`
- SHA-256 do módulo ativo: `0190bd0a337c235e017c013fdff7f75ddcb92a2e3781c257e117eae23ebd3390`

## Diagnóstico

Na tentativa anterior, a auditoria do Core registou `handoff_created` para o target `sql-manager.database`. Não havia evento `handoff_redeemed`; o access log do phpMyAdmin também não continha pedido correspondente. Assim, CSRF, sessão, autorização e criação do handoff no Core tinham passado, mas o pedido foi recusado pelo pré-check local do listener Gateway antes do exchange mTLS. O broker e o phpMyAdmin não foram alcançados.

Os logs anteriores não registavam qual das verificações locais recusou o pedido. Não é possível atribuir retroativamente a falha a `Origin`, `Host`, scheme, path, target ou formato do handoff sem inventar evidência.

## Alteração

O próximo fluxo transporta um identificador aleatório de correlação, sem autoridade de autorização, desde a resposta de lançamento do Core até ao POST de handoff e ao exchange mTLS. O Core, o listener Gateway e o endpoint de exchange registam o identificador e um código fixo de resultado. O Gateway devolve o ID no header `X-Atlas-Request-ID`.

As recusas locais continuam a responder HTTP 400. Os motivos administrativos possíveis incluem host/path não correspondentes, HTTPS obrigatório, path de handoff divergente, target diferente, origem não autorizada, código inválido e ID de correlação ausente/inválido. Os logs não incluem corpo do POST, código de utilização única, cookies, credenciais, valores de `Origin` ou headers do cliente. Nenhuma validação de CSRF, CSP, mTLS, origem, sessão, recurso ou target foi relaxada.

## Validação e estado

- 45 testes focados passaram: Gateway, proxy runtime, broker client, host SQL port e composição standalone.
- Testes confirmam que origem/target incorretos mantêm HTTP 400 e que os logs incluem motivo e ID, sem handoff code ou origem enviados pelo cliente.
- Backup privado pré-publicação: `/opt/47flare-core-standalone/private-backups/atlas-signon-handoff-diagnostics-20261120T232956Z/`. As seis SQLite foram copiadas pela API Online Backup; todas passaram `integrity_check=ok`, com zero violações de foreign keys. Inclui snapshot privado da configuração, preflight, publisher, módulo e rollback.
- Preflight da configuração e catálogo reais: passou; SQL Manager 0.7.1 Desired/Applied ativo, composição `714b6636f37441f3af8b0183f927e0c1`.
- Core HTTPS `/core/health`: 200. Gateway HTTPS `/application-gateway/demo/health`: 200. As três unidades Core/Gateway estão ativas.
- Rollback disponível no backup privado em `rollback.sh`, apontando para a release anterior.

## Limite pendente

Esta publicação melhora a observabilidade e deixa o circuito pronto para uma nova tentativa. Ainda não identifica qual verificação falhou no clique anterior e não comprova Signon nem acesso phpMyAdmin. Após o próximo clique, correlacionar o `X-Atlas-Request-ID` com os eventos privados do Core/Gateway. Só depois corrigir a condição efetivamente observada. Não declarar Signon concluído sem abertura real do phpMyAdmin e consulta `SELECT`.
