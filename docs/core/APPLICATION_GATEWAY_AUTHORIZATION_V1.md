# Atlas Application Gateway Authorization v1.0.0 + extensões v1.1.0/v1.2.0

**Estado:** A extensão Gateway 1.1.0 está publicada no Atlas DEV com o upstream sintético. Acrescenta `service_id` resolvido, cookies de aplicação particionados por sessão e recibos mTLS opt-in para brokers. Mantém Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1. Consultar o [contrato Signon/Broker v1.1.0](APPLICATION_GATEWAY_SQL_SIGNON_V1_1.md) para a integração SQL. A política operacional continua sem broker/target SQL; phpMyAdmin não está integrado. Qualquer upstream real exige aprovação host-owned e prova própria de isolamento.

Esta branch acrescenta a extensão candidata **1.2.0** para autorização Superadmin por recurso (ver [Core Resource Authorization v1](ADMIN_RESOURCE_AUTHORIZATION_V1.md)). A release DEV continua em 1.1.0 até publicação. A política Superadmin exige `admin_operation`, grant host-owned temporário, ligação à sessão/conta/recurso e revalidação por pedido. O target sem essa política mantém Superadmin recusado; não há fallback por papel.

Este contrato permite a um gateway externo, autorizado pelo host, encaminhar pedidos para uma aplicação configurada depois de obter uma decisão atual do Core. O gateway não lê a SQLite do Core, não recebe cookies Atlas e não escolhe identidade, conta, serviço ou upstream a partir de valores do browser.

## Versões e fronteira

- Plugin Contract: `1.0`.
- Core API: `1.1.0`.
- Resource Registry: `v1`.
- Extensão base: `application-gateway-authorization/1.0.0`; extensão broker: `application-gateway-authorization/1.1.0` (`core/application_gateway.py`).
- Extensão candidata nesta branch: `application-gateway-authorization/1.2.0`; acrescenta `required_permissions`, `admin_operation`, binding do grant administrativo aos handoffs/sessões e claims broker admin-scoped. A extensão 1.2 não está publicada no DEV até uma release identificada.
- Operação DEV: consultar [`APPLICATION_GATEWAY_DEV_OPERATIONS.md`](APPLICATION_GATEWAY_DEV_OPERATIONS.md) e o respetivo registo de release.
- A extensão é separada do manifesto de plugin. A política que liga um target a uma distribuição, serviço declarativo, permissão e tipo de recurso é aprovada pelo host numa allowlist privada.
- A extensão não cria sessões de browser Atlas para o gateway. O gateway mantém o seu cookie seguro e um handle opaco server-side.

## Fluxo

1. O browser, já autenticado no Core, faz `POST /dashboard/application-gateway/launch/<target>` com CSRF. O formulário fornece apenas a seleção de conta e o resource ID; o host valida identidade, membership, conta ativa, serviço declarado/associado, plugin ativo, permissão e estado do recurso antes de aceitar esses valores.
2. O Core cria um código aleatório de uso único, válido por 60 segundos, ligado à sessão Atlas, conta, recurso, target, gateway e origem HTTPS exata. O browser envia-o por POST ao gateway; o código nunca é colocado num URL. O gateway confere também o `Origin` browser contra a lista de origens Core permitidas, mitigando login CSRF.
3. O gateway troca o código por mTLS em `POST /application-gateway/v1/exchange`. O Core verifica o certificado do gateway, a origem e volta a verificar a autorização atual. A troca é atómica e não pode ser reutilizada.
4. O gateway guarda o handle Atlas numa SQLite própria, privada, e envia ao browser apenas um ID aleatório de sessão assinado. O cookie é `Secure`, `HttpOnly`, `SameSite=Lax`; a chave de assinatura tem pelo menos 32 bytes. `Lax` permite o redirecionamento top-level GET após o handoff POST, sem enviar o cookie em pedidos cross-site mutáveis.
5. Para **cada** pedido à aplicação, o gateway chama `POST /application-gateway/v1/authorize` por mTLS com o handle, método, caminho, origem, timestamp e request ID aleatório. O Core consome o request ID uma única vez e reconsulta os adapters canónicos. Não há cache de decisões.
6. Só uma resposta HTTP 200 com `allowed=true`, claims completos e `service_id` permite encaminhar o pedido ao upstream fixo configurado no gateway. Para targets com broker aprovado, o Core acrescenta um recibo de uso único enviado apenas ao upstream como header interno. Qualquer erro de transporte, timeout, estado desconhecido ou negação impede o encaminhamento.

O handoff só inicia uma sessão do gateway; não concede autorização duradoura. A autorização é reavaliada antes de cada novo pedido. Logout invalida o binding Atlas; mudar a conta ativa invalida os handles associados à sessão; mudanças de membership, pacote, serviço, grant, estado do plugin ou Resource Registry são lidas novamente no pedido seguinte. Uma consulta já iniciada pode continuar no servidor protegido: a revogação não promete cancelar uma operação em execução.

## O que é validado

O host compõe estas verificações, pela ordem fail-closed:

- Impressão digital SHA-256 do certificado cliente mTLS e gateway explicitamente autorizado.
- Sessão Atlas ativa, binding registado, utilizador ativo e versão de sessão atual.
- Associação ativa à conta selecionada; para Superadmin, conta ativa validada pelo host.
- Resolução do `service_key` declarativo para exatamente uma associação de serviço ativa da conta.
- Estado atual do plugin e confirmação de que serviço, permissão e resource type constam do manifesto verificado da distribuição aprovada.
- Permissão efetiva do utilizador, incluindo grants, pacote e overrides; o `deny`/revogação prevalece segundo a política Core existente. Superadmin continua sujeito a conta/serviço/recurso ativos.
- Resource Registry: account ID, provider, resource type, service ID concreto, provider epoch e `status=active` têm de corresponder ao recurso vinculado no lançamento.
- Origem HTTPS exata, método permitido, caminho normalizado, timestamp dentro da janela e request ID inédito.

O browser nunca fornece o gateway ID, sujeito autenticado, binding Atlas, versão, serviço efetivo ou conta efetiva como autoridade. O ID de recurso recebido no formulário de lançamento é apenas uma seleção: o Core valida e vincula-o; pedidos posteriores têm de corresponder ao ID vinculado. O proxy não usa headers de resource ID do browser para alterar o vínculo.

## API privada

`POST /application-gateway/v1/exchange`

```json
{"target_id":"sql-manager.database","code":"<one-time-code>"}
```

O header `Origin` tem de coincidir com a origem HTTPS allowlisted. A resposta contém o handle opaco e expiração, com `Cache-Control: no-store`. O handle não deve ser entregue ao browser, registado ou incluído num URL.

`POST /application-gateway/v1/authorize`

```json
{
  "gateway_id":"gateway-sql-lab",
  "request_id":"<random-unique-id>",
  "timestamp":1794650400,
  "session_handle":"<server-only-handle>",
  "target_id":"sql-manager.database",
  "method":"POST",
  "path":"/index.php",
  "origin":"https://db.example.test",
  "resource_id":"res_<bound-resource>"
}
```

O certificado TLS do cliente determina a identidade do gateway; o campo `gateway_id` tem de concordar com essa identidade. A resposta não é cacheável. Em caso de autorização permite ao gateway transmitir à aplicação, por headers `X-Atlas-*` criados pelo gateway, o sujeito, a conta, o recurso, a permissão e `service_id` validados pelo Core. Para targets com `broker_id`, também envia `X-Atlas-Authorization-Receipt`; esse valor só pode ser usado server-to-server pelo broker mTLS. Valores `X-Atlas-*` recebidos do browser são removidos antes do encaminhamento. O gateway encaminha apenas quando recebe HTTP 200, `allowed=true` e todos os claims necessários.

## Integração por plugin

Um plugin não recebe acesso direto às APIs privadas mTLS. A interface do plugin apresenta uma ação para o recurso selecionado e submete um formulário `POST` para `/dashboard/application-gateway/launch/<target_id>`, com o token CSRF normal do Core e os campos `account_id` e `resource_id`. O target tem de ter sido aprovado pelo host e estar ligado a serviço, permissão e tipo de recurso declarados no manifesto verificado do plugin. O Core deriva a identidade da sessão; não aceitar identidade, gateway, serviço ou upstream como campos de autoridade do browser.

O formulário devolve uma página de handoff sem cache, que envia o código de uso único por POST ao caminho do Gateway configurado. O plugin deve abrir esse POST na janela pretendida e não guardar o código. A rota privada de autorização nunca é chamada pelo browser. Um plugin não pode construir um URL para selecionar um upstream.

No DEV, o caminho `/application-gateway/demo/` termina num upstream sintético estático. A política de demonstração usa um recurso de laboratório existente para exercitar o autorizador Core; não encaminha pedidos para Maily, Stalwart, SQL Manager, phpMyAdmin ou bases de dados. Nenhum plugin foi alterado para adicionar um botão nesta missão.

## Configuração host-owned

O ficheiro privado `${ATLAS_INSTANCE_ROOT}/application-gateway.json` usa modo `0600`, dono igual ao utilizador do serviço, e formato:

```json
{
  "format": 1,
  "gateways": [
    {
      "gateway_id": "gateway-example",
      "certificate_sha256": "<64 hex chars>",
      "target_id": "plugin.target",
      "plugin_id": "plugin",
      "service_key": "plugin.service",
      "permission": "plugin:view",
      "resource_type": "resource",
      "allowed_origins": ["https://app.example.test"],
      "launch_origins": ["https://core.47flare.com"],
      "gateway_path": "/application-gateway/example",
      "methods": ["GET", "HEAD", "POST"],
      "session_ttl_seconds": 900,
      "request_skew_seconds": 30,
      "broker_id": "broker-id-opcional"
    }
  ],
  "brokers": [{"broker_id":"broker-id-opcional", "certificate_sha256":"<64 hex chars>"}]
}
```

Os valores do exemplo ilustram o formato: `plugin`, `plugin.service`, `plugin:view` e `resource` têm de existir no manifesto verificado da distribuição aprovada; não copiar estes identificadores para um host sem os declarar. Os valores entre `<...>` são marcadores, não configuração pronta. O ficheiro não contém chaves privadas nem URLs de upstream.

O processo do host pode expor apenas a API mTLS isolada, sem expor as rotas do Dashboard:

```text
python -m core.standalone serve-application-gateway-host \
  --instance-root <instance-root> --bind <private-host-address> --port 18771 \
  --certificate <host-cert.pem> --private-key <host-key.pem> --client-ca <gateway-ca.pem>
```

O endereço tem de ser privado e acessível apenas ao gateway. O listener exige TLS 1.2+ e certificado cliente; a allowlist de impressões SHA-256 é aplicada também no handler. Não se deve iniciar um listener HTTP alternativo.

## Gateway independente

`create_gateway_proxy_app(...)` é uma app WSGI autónoma. A configuração host-owned associa cada target a uma origem HTTPS distinta e a um upstream fixo. A configuração do browser não consegue selecionar um host, porta ou esquema. As chamadas ao Core usam mTLS com validação da CA. O processo não importa nem consulta stores Atlas.

O proxy limita bodies a 16 MiB, timeouts a 60 s, remove cookies/Authorization Atlas e headers hop-by-hop, conserva método, corpo, respostas e cookies da aplicação, e não transforma POST em GET. Cookies da aplicação são renomeados com um namespace hash da sessão Gateway e revertidos apenas para essa mesma sessão; cookies Atlas/Core não são enviados ao upstream. Os tokens/cookies CSRF nativos da aplicação protegida são encaminhados sem alteração semântica. Para executar com TLS diretamente no gateway, publicar o WSGI app atrás de um servidor HTTPS configurado com a origem exata; não confiar em `Forwarded`/`X-Forwarded-*` enviados pelo browser.

### Bloqueio obrigatório do acesso direto ao upstream

O proxy não consegue, sozinho, impedir que outro processo alcance o upstream. A demonstração DEV usa um upstream sintético em `127.0.0.1:18774`, regras nftables numa tabela própria do CT 47000 que limitam essa porta ao UID do Gateway, e um listener de Gateway acessível apenas ao Edge `10.50.0.101`. O listener de autorização fica limitado a `10.50.0.100:18771`, com mTLS e impressão digital explicitamente aprovada. O vhost Caddy encaminha apenas o caminho de demonstração e usa mTLS com validação da CA para o proxy. Isto não autoriza expor phpMyAdmin nem prova isolamento de outro upstream. Para cada aplicação real, aplicar e testar uma fronteira equivalente antes de configurar o target.

## Auditoria, falhas e concorrência

O Core guarda a auditoria do gateway sem tokens, paths completos, corpo HTTP, credenciais ou dados pessoais; identificadores de sujeito/conta são substituídos por hashes curtos. O gateway não regista handle, código de handoff, cookies nem payloads. Aplicações protegidas podem auditar operações funcionais próprias.

- Timeout ou indisponibilidade do Core: gateway responde 503 e não encaminha.
- Core responde deny ou sessão expirada: gateway responde 403/401 e não encaminha.
- Certificado não autorizado ou replay: negação; não tenta um canal alternativo.
- Gateway indisponível: aplicação não está disponível por esse caminho.
- Logout/mudança de conta: pedidos subsequentes são recusados imediatamente; uma consulta já entregue à aplicação pode continuar.
- Repetição legítima do browser usa um novo request ID por pedido. O request ID repetido nunca é encaminhado.

## Compatibilidade e maturidade

O contrato não adiciona campos ao `PluginManifest`, não altera rotas de plugin existentes nem faz upgrade da Core API ou Resource Registry. É uma extensão host-owned versionada. As rotas mTLS e adapters host estão implementados; a composição standalone opcional e os hooks de binding cobrem login local, login de cliente, OAuth Google, logout, seleção de conta e mudança de password.

O fluxo de autorização por pedido, handoff, CSRF, replay, isolamento de sessão do proxy e falhas fail-closed passou por testes HTTP sintéticos. O deployment DEV valida listener mTLS, regra do Edge, TLS do Caddy e upstream sintético. A instalação de aplicações reais continua sujeita a certificados próprios, política host-owned, ACL do upstream e testes de autorização específicos. A integração phpMyAdmin permanece **não implementada**.
