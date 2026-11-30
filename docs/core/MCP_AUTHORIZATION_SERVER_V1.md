# Authorization Server Core para integrações externas

**Estado:** implementação candidata em worktree dedicada; revisão Atlas pendente. Não integrada nem publicada.
**Âmbito inicial:** Mission Control MCP, só leitura.
**Biblioteca:** Authlib já é dependência do Core. OAuth 2.1 Authorization Code, PKCE S256, cliente público e emissão/rotação/revogação de tokens devem usar Authlib; o Core limita-se a persistência, consentimento, identidade, autorização e política de clientes.

## Fronteiras

- O Core standalone mantém a autoridade sobre identidade ativa, memberships, conta, permissões, serviços, estado dos plugins, Resource Registry, auditoria e revogação.
- O login humano continua a usar a integração Google OIDC existente e o subject Google já associado à identidade Core. Email, nome, claims ou tokens Google não são uma identidade MCP nem substituem a associação existente.
- Authorization Server é uma capacidade Core reutilizável. O MCP Server continua uma aplicação de transporte separada e só recebe uma projeção de claims de um token Core validado.
- A composição Core fornece ao handler MCP contextos request-scoped e portas tipadas; não expõe sessão Flask, ligação SQLite, secret de sessão, objeto global, tabela ou regra de autorização duplicada.
- O OAuth consent concede ao cliente apenas os scopes MCP read-only aprovados. Cada chamada resolve identidade e conta atuais, chama a autorização Core e lê o Resource Registry; o papel Superadmin, por si só, não concede permissões de plugin.

## Protocolo e interoperabilidade

Metadata RFC 8414 e RFC 9728 anunciam, pelo menos, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `revocation_endpoint`, `introspection_endpoint`, `code_challenge_methods_supported: ["S256"]`, scopes apenas de leitura e o identificador do resource MCP.

O fluxo suporta RFC 7591 Dynamic Client Registration para clientes MCP que o usam. DCR é rate-limited, cria clientes públicos sem segredo e não concede autorização por si. Redirect URIs são validados por Authlib; aceitar apenas redirects HTTPS registados pelo cliente e loopback HTTP estritamente conforme a especificação OAuth para aplicações nativas. A confirmação de consentimento mostra o nome e todos os URIs de callback registados. O cliente OAuth independente do MCP Python SDK foi exercitado em Streamable HTTP: descoberta PRM/AS, DCR, PKCE, retry com bearer, `tools/list` e `tools/call` passaram. Um teste composto também atravessa o Authorization Server Core e a rota do adapter Core reais deste checkout, com stores de identidade sintéticas. É validação de protocolo/código local, não uma certificação de cada aplicação cliente nem prova do Core DEV.

A revisão MCP da especificação de 2026-07-28 prefere Client ID Metadata Documents (CIMD) face ao DCR. CIMD não está anunciado nem implementado: a busca de documentos client-owned introduz risco SSRF, requer validação DNS/IP/redirect e decisão de confiança Atlas. O SDK Python atual continua a completar o fluxo com DCR quando CIMD não é anunciado; testar clientes terceiros reais permanece parte do E2E DEV.

O endpoint de autorização exige sessão Core autenticada e CSRF no consentimento. A interface mostra o nome e os URIs de callback registados pelo cliente, MCP server, operações read-only, contas pretendidas e duração. Utilizadores multi-account escolhem contas; cada pedido posterior resolve a conta selecionada de novo. Superadmin vê apenas contas com `admin:accounts:view` efetivo por conta, confirmado pelo Core antes do consentimento e revalidado em cada chamada `available_accounts`; escolhe explicitamente o contexto, sem impersonation. A auditoria fallback do adapter guarda SHA-256 do subject, nunca o subject bruto.

### Lifecycle de clientes DCR e diagnóstico de `invalid_client`

Cada resposta de uma rota OAuth recebe `X-47Flare-Correlation-ID` (hex aleatório gerado pelo Core). Quando Authlib não encontra um cliente DCR ativo, a consulta de cliente regista `auth.oauth_client_lookup` e uma linha operacional `mcp_oauth_client_lookup_denied`, ambos com o mesmo correlation ID, um reason-code allowlisted e apenas SHA-256 de referência do client id. O handler de autorização regista também a classe segura da exceção Authlib e o OAuth error padronizado, nunca o client id, parâmetros, state, redirect URI, cookies ou texto da exceção.

Reason-codes de lookup: `oauth_client_not_registered`, `oauth_client_revoked`, `oauth_client_expired` e `oauth_client_id_invalid`. Um `invalid_client` sem lookup classificável fica `oauth_client_authentication_failed`; falhas OAuth restantes ficam `authorization_request_invalid`. Um client revogado/inativo é rejeitado por desenho e nunca é reativado. Depois de limpar a configuração local DCR, o cliente externo deve fazer novo POST RFC 7591 a `/oauth/register`, guardar o novo registo devolvido e iniciar Authorization Code + PKCE com esse novo client id. Não reutilizar client ids de testes revogados, nem alterar diretamente a store OAuth.

Operadores correlacionam falhas pelos timestamps UTC e `X-47Flare-Correlation-ID`, procurando `auth.oauth_client_lookup` e `auth.oauth_consent_request` na Central de Logs. A página administrativa de limpeza continua a revogar grants/tokens/codes de clientes de validação; as linhas são retidas para auditoria e replay prevention.

## Tokens e revogação

- Authorization codes de curta duração, uso único, bound a client, redirect URI, sessão/identidade e PKCE S256 obrigatório. Depois da validação do client, redirect e PKCE, o Core reclama o code atomicamente antes da geração/gravação de tokens. Replay é negado e revoga tokens/família já emitidos pelo code, incluindo depois da expiração do registo do code.
- Access tokens opacos, aleatórios, audience-bound ao MCP resource, scope mínimo, curta duração e persistidos apenas como digest criptográfico.
- Refresh tokens rotativos, também persistidos como digest. A gravação dos tokens novos e invalidação do token anterior ocorrem numa transação SQLite `BEGIN IMMEDIATE`; falha da gravação conserva o token antigo. Um refresh concorrente que chega depois do primeiro commit é tratado como reutilização: revoga toda a família, incluindo o novo access token, e é auditado.
- Revogação RFC 7009 invalida a família/grant e tem efeito na próxima verificação. RFC 7662 introspection é privada ao resource-server MCP e devolve somente claims allowlisted.
- MCP resource server consulta introspection para cada pedido de sessão/call protegido, sem cache positivo que permita manter tokens revogados. O Core volta a avaliar membership, estado, grants/overrides/entitlements e recurso a cada ferramenta; mudanças têm efeito imediato mesmo num cliente MCP conectado.

**Validação:** testes concorrentes confirmam exatamente uma resposta por authorization code e por refresh token; replay do code nega nova emissão e revoga tokens anteriores, e replay concorrente do refresh revoga imediatamente toda a família. Foram validados PKCE errado sem consumir o code, expiração de access/refresh e limpeza após os períodos de retenção.

## Endpoints alvo

| Endpoint | Responsabilidade |
|---|---|
| `/.well-known/oauth-authorization-server` | Metadata RFC 8414 com issuer e endpoints canónicos HTTPS |
| `/.well-known/oauth-protected-resource` e variante com path MCP | Metadata RFC 9728 e issuer de autorização |
| `/oauth/register` | Registo RFC 7591 limitado e rate-limited |
| `/oauth/authorize` | Sessão Core, validação Authlib, consentimento e emissão de code |
| `/oauth/token` | Code + PKCE S256, refresh rotation e resource/audience validation |
| `/oauth/revoke` | Revogação RFC 7009, sem revelar se token existe |
| `/oauth/introspect` | RFC 7662 para o MCP resource server confiável; não é endpoint público anónimo |

## Auditoria, rate limits e armazenamento

Limites são aplicados atomicamente por IP e, quando conhecido, também por combinação IP/client. Janelas: DCR 8/min e 32/h; autorização 20/min e 80/h; token, refresh e revogação 30/min e 120/h; introspection e ferramentas MCP 120/min e 480/h. Corpos DCR/token têm máximo de 16 KiB; revoke/introspection, 8 KiB; pedidos do adapter Core, 32 KiB. Endpoints autenticados também são sujeitos a throttling, com buckets pseudónimos HMAC. Contabilizar allow, deny, consent, scope/account selecionados por referências pseudonimizadas, troca de code, refresh rotation/reuse, token revoke, throttling e falhas. Nunca guardar token, code, verifier, cookie, state, email, conteúdo de ferramenta, query ou exceção de fornecedor em logs.

O schema SQLite privado tem versão 4 e migrações aditivas transacionais ao compor a aplicação. Tokens guardam apenas o digest do authorization code de origem para que replay possa revogar tokens emitidos por esse code. Códigos expirados sem tokens ligados são removidos após um dia; códigos que originaram tokens ficam como tombstones até a retenção desses tokens terminar (tokens ficam até 30 dias após a expiração). Buckets de rate limit são removidos após 24 horas. Registos de clientes inativos são desativados e removidos após 90 dias sem utilização, quando já não têm códigos/tokens retidos. Índices de expiração tornam a limpeza seletiva. A migração de schema não apaga conteúdo de outras stores.

## Adapter MCP/Core

A porta Core de leitura deriva a identidade do access token validado e o selector de conta como entrada não fiável. `available_accounts` usa account-context/directory Core; `available_services` usa services por conta; `effective_permissions` consulta o resultado atual dos grants e overrides; `authorized_resources` usa Resource Registry discovery. Todos os métodos recebem um authorization context request-scoped validado pelo Core, emitem auditoria Core e falham fechados quando a auditoria ou qualquer store está indisponível.

O adapter nunca consulta tabelas de domínio diretamente, nunca converte o selector em autoridade, nunca assume “todas as contas”, e nunca contorna o `AuthorizationService`, `SuperadminAccountContextResolver`, `SuperadminAccountDirectory` ou `SQLiteResourceRegistry`. O catálogo de cinco ferramentas é read-only; sem tools de criação, edição, envio, provisioning ou administração.

## Revisão Atlas obrigatória antes da integração

Solicitar confirmação de: branch/SHA predecessor compatível com Core DEV; capacidade Authlib e APIs/mixins aceites na versão fixada; política de DCR e redirect URIs; semântica de consent para Superadmin/multi-account; contexto OAuth request-scoped que reusa `AuthorizationService` e Resource Registry; localização/schema upgrade e retenção; segredo de confiança de introspection MCP; rate limits e audit sink; alterações à callback Google; e release DEV/rollback. Nenhuma migration, wiring operacional, allowlist/plugin activation, merge ou publicação deste contrato fica aprovada pelo documento.

## Referências

- [Authlib Flask Authorization Server API](https://docs.authlib.org/en/latest/oauth2/authorization-server/flask/api.html)
- [Authlib PKCE / CodeChallenge](https://docs.authlib.org/en/stable/oauth2/authorization-server/flask/grants.html)
- [OAuth 2.1 MCP Python SDK client flow](https://py.sdk.modelcontextprotocol.io/client/oauth-clients/)
- [MCP SDK authorization guide](https://github.com/modelcontextprotocol/python-sdk/blob/main/docs/run/authorization.md)
- [MCP Python SDK OAuth client flow (DCR fallback and CIMD)](https://py.sdk.modelcontextprotocol.io/client/oauth-clients/)
