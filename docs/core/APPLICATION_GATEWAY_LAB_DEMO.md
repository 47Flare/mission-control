# Application Gateway — provas sintéticas e histórico laboratorial

**Referência de implementação:** `feature/atlas-application-gateway`, extensão `application-gateway-authorization/1.0.0`.

## Prova automatizada de HTTP/mTLS

`tests/test_application_gateway.py` levanta em loopback:

1. API host Atlas synthetic em HTTPS com certificado cliente obrigatório.
2. Gateway independente em HTTPS com certificado cliente para o host.
3. Aplicação protegida synthetic que imita o ciclo HTTP e CSRF da aplicação externa.

O teste troca um handoff de uso único, pede a página através do gateway, submete um POST com cookie e token CSRF nativos, revoga a permissão e confirma que o pedido seguinte recebe 403 sem chegar à aplicação. Também verifica flags de cookies, Host inválido, redirect, timeout e falhas de upstream, Core e gateway. Outros testes cobrem expiração, revogação de conta/membership, serviço, plugin, recurso, binding de logout/troca de conta, replay, certificado inválido, origin, método, caminho e indisponibilidade do adapter Core. O teste não liga à OpenAI, dados de clientes ou serviços partilhados.

Comando de execução:

```powershell
$env:PYTHONPATH="$PWD;.test-deps"
python -m unittest tests.test_application_gateway -v
```

## Demonstração ponta a ponta histórica no CT 47003 (2026-11-14)

Em 2026-11-14 foi montada uma composição descartável, apenas em loopback do CT 47003:

- Core sintético com login, CSRF, seleção de duas contas, rota de lançamento e API de autorização HTTPS/mTLS;
- gateway independente do Core, com cookie de browser Secure/HttpOnly/SameSite=Lax;
- cópia privada do phpMyAdmin **5.2.3**, servida por PHP built-in server;
- MariaDB **10.11.19** nova, com datadir próprio em `/run/atlas-appgw-lab/mysql`, duas bases sintéticas e utilizadores SQL limitados por base;
- regra nftables temporária, numa tabela exclusiva do laboratório, que permitia ao UID do gateway alcançar apenas o upstream de teste e bloqueava acesso direto à porta TCP desse upstream.

A tabela nftables, utilizador de serviço, processos e dados descartáveis foram removidos depois da validação. Não foram alterados a rede do node1, CT 247, serviços MariaDB/Nginx/PHP-FPM preexistentes ou phpMyAdmin instalado. A composição de teste não ficou instalada como serviço. Antes e depois do ensaio, Nginx e PHP-FPM mantiveram-se ativos com os mesmos processos/listeners; a unidade MariaDB já aparecia `failed`, embora o processo/listener preexistente na porta 3306 continuasse ativo, e esse estado não foi alterado.

Resultados HTTP observados:

1. Login Core sintético, CSRF, seleção da conta A e handoff de uso único concluíram; o gateway devolveu redirect 303 sem incluir o código no URL.
2. phpMyAdmin real abriu através do gateway, iniciou a sua sessão própria e preservou os cookies de aplicação; os cookies expostos receberam `Secure`. O POST SQL usou o token CSRF nativo do phpMyAdmin.
3. Uma consulta na base da conta A devolveu o marcador sintético esperado. A resposta através do phpMyAdmin não expôs o marcador da outra base; adicionalmente, o cliente MariaDB com o mesmo utilizador recebeu negação SQL ao consultar a base B.
4. A conta B iniciou sessão separada, consultou a sua base sintética e recebeu negação SQL ao consultar a base A. As credenciais SQL de A e B tinham apenas `SELECT` na respetiva base.
5. Claim de recurso de outra conta e Host HTTP não autorizado foram recusados. A tentativa direta ao upstream a partir de outro UID do CT expirou/foi bloqueada pela regra local; apenas o UID do gateway conseguiu encaminhar pedidos.
6. Revogar a permissão fez o pedido HTTP seguinte devolver 403. A troca de conta invalidou imediatamente o handle anterior; logout impediu a reutilização da sessão.
7. A suite HTTP confirmou também 502 perante upstream indisponível/timeout, 503 quando o Core deixa de responder e falha de ligação quando o gateway está parado.

O Core e as identidades desta demonstração eram sintéticos; nenhuma sessão, conta, recurso, credencial SQL ou dado da instância Atlas operacional foi utilizado. A composição prova o fluxo do contrato e o comportamento HTTP com o phpMyAdmin real, não uma integração publicada nem uma sessão Superadmin real do CT 47000.

## Garantias e limites

- A validação Atlas aplica-se a cada novo pedido HTTP ao gateway. A revogação bloqueia pedidos seguintes; não cancela uma consulta SQL que já chegou ao phpMyAdmin/MariaDB.
- A autorização HTTP do Core não interpreta SQL nem substitui privilégios SQL. O isolamento de bases demonstrado veio de utilizadores SQL com grants mínimos e independentes por base.
- O teste de acesso direto usou uma ACL nftables temporária e local ao CT, removida no final. A configuração de deployment continua a ter de oferecer uma fronteira persistente equivalente, como socket Unix com permissões dedicadas, mTLS no upstream ou ACL/firewall própria. O listener mTLS operacional no CT 47000 e a comunicação entre containers continuam fora deste laboratório.
- Esta execução foi um laboratório descartável sem deployment no Core DEV. A instalação posterior do Gateway com upstream sintético no CT 47000 está descrita em [`APPLICATION_GATEWAY_DEV_OPERATIONS.md`](APPLICATION_GATEWAY_DEV_OPERATIONS.md). Continua sem existir integração phpMyAdmin publicada; o laboratório de 14-11 não pode ser apresentado como validação operacional dessa integração.

Para execução reproduzível dos testes sintéticos, consultar [`APPLICATION_GATEWAY_AUTHORIZATION_V1.md`](APPLICATION_GATEWAY_AUTHORIZATION_V1.md) e executar `python -m unittest tests.test_application_gateway -v` com o ambiente isolado descrito em `AGENTS.md`.
