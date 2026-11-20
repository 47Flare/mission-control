# Application Gateway ↔ SQL Signon contract v1.1.0

**Estado:** extensão host-side publicada no Atlas DEV e validada com upstream sintético. A integração com o broker SQL, phpMyAdmin do CT 47003, configuração mTLS do broker e revogação MariaDB ainda não está instalada. Não declarar o fluxo phpMyAdmin concluído.

Este documento complementa [Application Gateway Authorization](APPLICATION_GATEWAY_AUTHORIZATION_V1.md). Mantém Plugin Contract `1.0`, Core API `1.1.0` e Resource Registry `v1`; versiona a extensão Gateway para `1.1.0`. O SQL Manager não deve importar módulos Python internos do Core nem consultar as stores do Atlas.

## Preflight obrigatório de uma candidata

Antes de trocar a release Core ou instalar uma distribuição SQL Manager nova,
executar `python -m core.gateway_preflight` com o mesmo interpretador e a
mesma venv que o serviço standalone utiliza. O comando recebe os ficheiros
privados exatos que serão publicados; não os reconstrói nem altera o estado:

```sh
/opt/47flare-core-standalone/venv/bin/python -m core.gateway_preflight \
  --instance-root /opt/47flare-core-standalone/instance \
  --gateway-config /opt/47flare-core-standalone/staging/application-gateway.json \
  --plugin-catalog /opt/47flare-core-standalone/staging/plugins.json \
  --wheel /opt/47flare-core-standalone/staging/47flare_sql_manager_plugin-0.7.1-py3-none-any.whl
```

O preflight resolve a distribuição pelo catálogo host-owned e pelo mesmo
loader verificado do arranque, compara os ficheiros instalados com a wheel,
valida a política Gateway através do mesmo loader de startup e lê Desired,
Applied e `composition_id` sem escrever nas stores. O resultado inclui SHA-256
da configuração, catálogo e wheel, target, identidade, serviço, capacidade,
recurso e compatibilidade Core. Não imprime fingerprints, caminhos internos,
segredos ou conteúdo da configuração.

Só publicar se `status=pass`. Copiar os mesmos bytes dos ficheiros de staging
para os caminhos efetivos e comparar novamente os SHA-256 antes do restart.
Em caso de falha, o código `reason` identifica o campo rejeitado; o loader
continua fail-closed. A validação sintética da função não substitui o preflight
executado contra os ficheiros privados da candidata real.

## IDs e política aprovada

O host deve configurar o target com estes identificadores, que correspondem ao manifesto SQL Manager 0.6.3:

| Campo | Valor |
|---|---|
| `target_id` | `sql-manager.database` |
| `plugin_id` | `sql-manager` |
| `service_key` declarativo | `sql-manager.sql` |
| `permission` | `sql-manager:view` |
| `resource_type` | `database` |
| `broker_id` | ID estável do broker aprovado pelo host |

O `target_id` é um ID do Gateway, não o service key. O Core resolve a associação concreta da conta para `service_id`, exige exatamente uma associação ativa e verifica o serviço, plugin, membership, grant, estado e recurso `database` ativo em cada pedido. A seleção da conta e do Resource Registry `resource_id` fica vinculada ao handoff. A aplicação não pode substituir a conta nem o recurso através de headers ou formulário.

`server_id`, nome físico da base e principal SQL **não** são claims de autorização do Gateway. O broker obtém esses valores exclusivamente do armazenamento privado do SQL Manager, revalida propriedade e limites, e confirma que o resource ID corresponde à base selecionada. Não aceita host, servidor, nome da base ou privilégios escolhidos pelo browser.

## Handoff e descoberta de claims

1. O SQL Manager apresenta «Abrir phpMyAdmin» apenas para um recurso `database` que o próprio plugin confirmou como pertencente à conta selecionada. Submete `POST /dashboard/application-gateway/launch/sql-manager.database` com CSRF Core e `account_id` + `resource_id`.
2. O Core deriva sujeito, binding e versão da sessão Atlas autenticada. Valida conta/membership, associação `sql-manager.sql`, plugin ativo, `sql-manager:view`, tipo/estado do recurso e cria o código de handoff de uso único já definido em Gateway Authorization v1.
3. O Gateway troca o código por mTLS. Em **cada** pedido HTTP subsequente, incluindo assets, formulários e pedidos CSRF do phpMyAdmin, volta a consultar o Core. Não guarda uma decisão de autorização em cache.
4. Para uma política host-owned com `broker_id`, a resposta mTLS de `/authorize` inclui o `service_id` resolvido e um `broker_receipt` aleatório de utilização única, validade de 15 segundos. O Gateway envia estes dados à aplicação apenas nos headers internos `X-Atlas-Service-ID` e `X-Atlas-Authorization-Receipt`. Nunca os devolve no body/header ao browser, URL, cookie ou log. O Gateway remove headers `X-Atlas-*` de entrada antes de criar os seus próprios claims.
5. O `SignonScript` executado no servidor phpMyAdmin lê o recibo do request interno e chama o broker SQL por canal privado autenticado. O broker apresenta o recibo, usando o seu certificado cliente mTLS, a `POST /application-gateway/v1/receipts/redeem` no host Core. O browser não chama este endpoint.
6. O Core consome o recibo atomicamente e uma só vez, verifica o certificado do broker, target/broker aprovados, validade, sessão Gateway não revogada/expirada e repete as validações canónicas de identidade, membership, serviço, plugin, permissão e Resource Registry. Qualquer falha consome/invalida o recibo e responde `403` sem claims.

O body devolvido ao broker contém apenas claims operacionais: `plugin_id`, `service_key`, associação concreta `service_id`, `subject_id`, `account_id`, Resource Registry `resource_id`, `resource_type`, `permission`, um `gateway_session_ref` opaco e `gateway_session_expires_at`. `broker_claims_expires_at` limita a cinco segundos a utilização da resposta recém-resgatada. Não inclui cookie Atlas, session binding, sessão interna, credenciais SQL nem dados de outras contas. Respostas têm `Cache-Control: no-store`; erros não revelam se o recibo existia.

Exemplo de pedido interno:

```http
POST /application-gateway/v1/receipts/redeem
Content-Type: application/json
```

```json
{"receipt":"<valor opaco obtido apenas no header interno X-Atlas-Authorization-Receipt>"}
```

É obrigatório mTLS e allowlist de fingerprint SHA-256 do certificado cliente do broker. A impressão do broker não pode ser reutilizada como certificado do Gateway. O Core só aprova o `broker_id` se a política do target o declarar e a respetiva entrada existir no ficheiro host-owned. Uma configuração antiga sem `brokers` continua válida para targets que não usam broker; uma política com `broker_id` falha fechada sem o hook de revogação host-side.

Formato host-owned aditivo:

```json
{
  "format": 1,
  "gateways": [{
    "gateway_id": "gateway-sql-lab",
    "certificate_sha256": "<fingerprint-do-gateway>",
    "target_id": "sql-manager.database",
    "plugin_id": "sql-manager",
    "service_key": "sql-manager.sql",
    "permission": "sql-manager:view",
    "resource_type": "database",
    "allowed_origins": ["https://core.47flare.com"],
    "launch_origins": ["https://core.47flare.com"],
    "gateway_path": "/application-gateway/sql-manager",
    "broker_id": "sql-manager-broker"
  }],
  "brokers": [{
    "broker_id": "sql-manager-broker",
    "certificate_sha256": "<fingerprint-do-cliente-mTLS-do-broker>"
  }]
}
```

O ficheiro permanece privado, modo `0600`; fingerprints são identificadores públicos. URLs de upstream, chaves privadas, passwords e segredos não pertencem a esta allowlist.

## Credenciais e privilégios MariaDB — responsabilidade SQL Manager

O Gateway não emite nem transporta credenciais MariaDB. O broker SQL deve:

- gerar um principal temporário único por lease e restringir o host de origem ao phpMyAdmin;
- limitar o principal a uma única base física, sem grants globais e sem `GRANT OPTION`;
- calcular privilégios como interseção entre os grants efetivos Atlas/SQL Manager para aquele utilizador, conta, serviço e recurso e a allowlist segura do broker;
- não inferir `CREATE`, `UPDATE`, `DROP`, administração de utilizadores ou DDL a partir de `sql-manager:view`;
- devolver credenciais exclusivamente ao `SignonScript` por canal server-to-server autenticado. Guardá-las apenas na sessão PHP privada, não em HTML, JavaScript, URL, headers do browser, cookies legíveis por JavaScript, logs, auditoria ou Resource Registry;
- nunca usar um utilizador MariaDB administrativo partilhado para a sessão do cliente.

O `SignonScript` é a fronteira phpMyAdmin suportada: configura `auth_type=signon`, lê o recibo do header interno e usa o broker. Guarda a credencial SQL na sessão PHP privada do phpMyAdmin e mantém os mecanismos de CSRF nativos. Não coloca recibo ou password em redirects/URLs.

## Sessões e cookies

- O cookie Gateway continua `Secure`, `HttpOnly`, `SameSite=Lax`, assinatura forte e validade limitada.
- Cookies da aplicação são reescritos para o namespace `atlas_app_<hash-opaco-da-sessão>_<nome-original>`. O proxy remove esse prefixo apenas ao encaminhar cookies para a mesma sessão Gateway.
- Cookies Atlas/Core e o cookie Gateway não são encaminhados ao upstream. Cookies de duas sessões Gateway não são intercambiáveis. `Set-Cookie` do phpMyAdmin mantém `Secure`, caminho restrito ao target e atributos de sessão; CSRF do phpMyAdmin continua inalterado semanticamente.
- A resposta do Gateway não expõe recibos ou claims em headers. Só os headers internos de request passam para o upstream.

## Revogação e leases

O Gateway recusa, de forma síncrona, o próximo pedido HTTP se a sessão expirar, o utilizador for desativado, houver logout ou mudança de conta, a membership, serviço, plugin, grant, entitlement ou recurso for removido/revogado. A recusa ocorre antes do encaminhamento ao phpMyAdmin. Logout e mudança de contexto também invalidam recibos ainda não resgatados e chamam o hook síncrono `broker_lease_revoker(broker_id, gateway_session_ref, reason)` para cada sessão Gateway afetada.

Uma alteração de grant/serviço/identidade é observada na primeira autorização HTTP seguinte; se for negada, o Core invoca o hook síncrono para revogar os leases associados. O hook tem de ser idempotente e confirmar que a revogação foi aceite. Falha é auditada e colocada numa outbox privada durável para retry; **não** permite o pedido HTTP. O broker mantém ainda uma limpeza periódica limitada como recuperação de falha do host/broker, nunca como mecanismo exclusivo.

O broker, não o Gateway, é responsável por marcar o lease revogado, executar `DROP USER`/invalidar o principal temporário, limpar a sessão PHP do phpMyAdmin se disponível e terminar ligações MariaDB existentes quando necessário e suportado (por exemplo, encerrando sessões do principal temporário). A ação deve ser idempotente e limitada ao lease/base. A revogação Atlas impede novos pedidos através do Gateway imediatamente; uma query já encaminhada pode terminar. Não prometer cancelar automaticamente operações em execução.

**Estado de implementação:** o Gateway guarda referências opacas numa tabela lateral para manter inalterada a tabela `gateway_sessions` v1.0, rejeita recibos repetidos/expirados/revogados, oferece o hook síncrono e mantém uma outbox durável de revogação com retry explícito na classe host. Assim, o rollback de código para a versão anterior pode continuar a inserir e ler sessões. A composição standalone atual ainda não dispõe de um adaptador de broker; por isso, uma allowlist com `broker_id` falha fechada até esse adaptador genérico ser ligado. O agente SQL Manager deve implementar endpoint de broker/sign-on/revoke e o Atlas deve ligar o adaptador ao lifecycle do Core antes de ativar o target no DEV.

## Testes e critérios para ativar o target

Antes de apontar para phpMyAdmin real, validar em upstream sintético:

- cliente A autorizado, B negado e IDs manipulados negados;
- `service_id` exato derivado da associação ativa; associação/serviço ou plugin desativado recusam;
- recibo mTLS aprovado, one-use, bound a conta/recurso/sessão, expiração em 15 s e segunda redemption negada;
- permissão revogada entre emissão e redemption rejeitada; revoke síncrono em logout, mudança de conta e primeiro pedido negado;
- broker/Core/upstream indisponível: fail closed, sem claims ou credenciais;
- cookies Atlas nunca encaminhados, cookies phpMyAdmin preservados dentro de uma sessão, duas sessões isoladas;
- CSRF nativo phpMyAdmin continua validado; sem acesso direto público ao upstream.

Depois, fazer a validação HTTP real apenas no CT 47003 com utilizadores sintéticos e um principal DB temporário scoped à base selecionada. Não aceder ao CT 247.

### Responsabilidades

**Atlas/Gateway:** host-owned policy, target mapping, service ID, sessão/recibo mTLS, revalidação por pedido, isolamento de cookies, lifecycle/revocation hook e auditoria sem segredos. Ficheiros centrais: `core/application_gateway.py`, `core/standalone.py`, `tests/test_application_gateway.py`.

**SQL Manager:** botão e POST Core com CSRF, validação/propriedade da base, resolução server/database no Plugin Storage, broker mTLS para `/receipts/redeem`, endpoint server-side de lease/revoke, SignonScript PHP e política de grants temporários. Nenhum componente deve depender de SQLite interna do Core.

Não instalar o target SQL no Gateway DEV até o broker/revoker e a fronteira privada do phpMyAdmin estarem implementados e validados. O target de demonstração sintético existente continua independente.
