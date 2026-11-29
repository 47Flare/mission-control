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

O fluxo suporta RFC 7591 Dynamic Client Registration para clientes MCP que o usam. DCR é rate-limited, cria clientes públicos sem segredo e não concede autorização por si. Redirect URIs são validados por Authlib; aceitar apenas redirects HTTPS registados pelo cliente e loopback HTTP estritamente conforme a especificação OAuth para aplicações nativas. Client ID Metadata Documents não são buscados sem decisão Atlas sobre prevenção SSRF.

O endpoint de autorização exige sessão Core autenticada e CSRF no consentimento. A interface mostra o nome/redirect do cliente, MCP server, operações read-only, contas pretendidas e duração. Utilizadores multi-account escolhem contas; cada pedido posterior resolve a conta selecionada de novo. Superadmin vê apenas contas aprovadas pelo resolver Core e escolhe explicitamente o contexto, sem impersonation.

## Tokens e revogação

- Authorization codes de curta duração, uso único, bound a client, redirect URI, sessão/identidade e PKCE S256 obrigatório.
- Access tokens opacos, aleatórios, audience-bound ao MCP resource, scope mínimo, curta duração e persistidos apenas como digest criptográfico.
- Refresh tokens rotativos, também persistidos como digest; reutilização de um token anterior revoga a família inteira e é auditada.
- Revogação RFC 7009 invalida a família/grant e tem efeito na próxima verificação. RFC 7662 introspection é privada ao resource-server MCP e devolve somente claims allowlisted.
- MCP resource server consulta introspection para cada pedido de sessão/call protegido, sem cache positivo que permita manter tokens revogados. O Core volta a avaliar membership, estado, grants/overrides/entitlements e recurso a cada ferramenta; mudanças têm efeito imediato mesmo num cliente MCP conectado.

**Limitação de revisão:** a rotação sequencial e reutilização foram testadas, mas ainda falta fechar a atomicidade sob duas requisições de refresh simultâneas. A limpeza/retention de buckets de rate-limit e de registos expirados também precisa de ser concluída ou formalmente aprovada pelo Atlas antes de operação.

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

Aplicar limites separados por IP/client a DCR, autorização, token, refresh, revogação e introspection. Contabilizar allow, deny, consent, scope/account selecionados por referências pseudonimizadas, troca de code, refresh rotation/reuse, token revoke, throttling e falhas. Nunca guardar token, code, verifier, cookie, state, email, conteúdo de ferramenta, query ou exceção de fornecedor em logs.

As tabelas OAuth são persistidas no armazenamento privado Core com schema explícito e operação aditiva de upgrade. O arranque não executa migration implícita. Consentimentos/grants mantêm o estado para revogação de utilizador, administrador ou client; code/token/family têm expiração e índices de limpeza segura.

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
