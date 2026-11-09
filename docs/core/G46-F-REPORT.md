# G46-F — Core independente e autenticação

## Base e estado

- Base G45 verificada: `87be179dfcf3fb9c5d36c712ebe0eb8b2791eabe`.
- Branch: `feature/g46-core-identity`.
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-forge`.
- Sem alterações na worktree G45/Inter; sem push, publicação, credenciais reais, contacto com Google ou operações externas.
- Commit G46-F: será registado após validação final.

## Matriz antes/depois

| Responsabilidade | Antes desta alteração (base G45) | Depois | Autoridade preservada |
|---|---|---|---|
| Contratos de identidade/autorização | `IdentityService`, `AuthorizationService` e `CoreServices` já publicados em `core/contracts.py`; adapters legacy fazem a ponte | Mantidos; `LegacyAuthorization` valida também o formato canónico antes do bypass de superadmin, inclusive fora do `PluginManager` | Nenhum segundo sistema de identidade ou política |
| Identidade corrente | `LegacySessionIdentity` lê a sessão assinada e revalida o utilizador/contexto em `clients.py` | Sem alteração; composição legacy e modular injeta o mesmo adapter | `clients.py` e sessão atual |
| Autorização | Core delega em `clients.py`/`support.py`; permissões desconhecidas são negadas para clientes; superadmin passa permissões canónicas de plugins confiáveis | Pedidos malformados passam a falhar fechado antes do bypass; permissões canónicas de extensões confiáveis continuam compatíveis | Regras de módulos e suporte existentes |
| Lifecycle de sessão | `HostSessionLifecycle` partilhado; adapters Legacy/Lab herdam transições comuns | Sem alteração; estabelecimento, rollback, renovação, CSRF, expiração e invalidação continuam centralizados | Cookie/sessão Flask e writer canónico do host |
| OAuth | `CoreOAuthFlow` e provider Authlib separado da composição; `auth.py` fornece configuração e rotas públicas | Sem alterações operacionais; fluxo continua injetável no Core, com laboratório sintético separado | Authlib, resolver `clients.py` e allowlist/subject de admin |
| Seleção de conta/delegação | Handlers existentes usam `clients.user_contexts`, `set_user_context` e verificações vivas | Sem alteração; sem armazenamento ou lógica paralelos | Esquema e regras atuais de membership/delegação |
| Auditoria | `AuditSink` é contrato comum; `LegacyAudit` só regista nomes de eventos/campos em logging; sink SQLite laboratorial é explícito | Requisitos duráveis registados; nenhum sink operacional novo nem migração | Tabelas de auditoria de domínio existentes, sem lhes alterar semântica |

## Alteração implementada

`LegacyAuthorization.authorize` agora exige `module:action` canónico antes de aceitar superadmin. Isto fecha a lacuna de validação quando o adapter é chamado diretamente por composição de host ou código de menu/contexto, fora do registo do Plugin Manager. O formato coincide com `PluginContext.add_permission`; nomes de módulos e ações não são restringidos, preservando extensibilidade para plugins confiáveis.

Os testes novos cobrem permissões malformadas para superadmin, uma permissão extensível canónica de plugin e a revalidação do utilizador do caminho `account:view`.

## Contratos reutilizados

- `IdentityService.current_identity() -> Identity | None`.
- `AuthorizationService.authorize(AuthorizationRequest) -> AuthorizationDecision`.
- `SessionLifecycleService`: `establish`, `rotate_csrf`, `renew`, `expire`, `invalidate`.
- `AuditSink.emit(event, fields)`.
- `OAuthProvider`: `authorization_url(configuration, state, nonce)` e `exchange_and_validate(code, configuration, nonce)`; a saída validada é `VerifiedOAuthIdentity`.
- `OAuthIdentityResolver(VerifiedOAuthIdentity) -> Identity | None`.
- `OAuthStateStore.store/consume`; para uso operacional, `consume` necessita semântica atómica de uso único.
- Composição legacy usa `mount_legacy_dashboard` e a modular recebe `CoreServices`; ambas usam `LegacySessionIdentity` e `LegacyAuthorization`. O lifecycle comum é `HostSessionLifecycle`.

## Dependências eliminadas e restantes

- Eliminada dependência implícita de validação apenas no `PluginManager` para a sintaxe de permissões: o adapter de autorização valida também chamadas diretas.
- Nenhuma nova implementação de login, identidade, membership, delegação, seleção de conta, store ou Plugin Manager foi criada.
- `auth.py` ainda compõe Flask, Authlib, configuração operacional, rotas públicas e redirecionamentos; `clients.py` permanece autoridade para utilizadores, memberships, contexto e permissões; `support.py` mantém política de tickets.
- Adapters `core.legacy_adapters` ainda importam `clients.py`/`support.py` em runtime. O bootstrap legacy ainda monta handlers e módulos legacy. Esta entrega não afirma independência funcional total.

## Requisitos antes de persistência operacional

### Sessões e revogação

- Escolher/reutilizar a autoridade de persistência de sessões aprovada e definir identificador opaco, expiração, renovação, revogação individual/global e índice por utilizador/identidade.
- `revoke` e a revalidação de `current_identity` precisam de garantias atómicas/transacionais e consistentes entre processos; CSRF e invalidar cookie, por si só, não revogam cópias concorrentes de um cookie assinado.
- Rever retenção, limpeza, migração compatível e impacto nos clientes antes de qualquer mudança de esquema. Não criado store paralelo nesta missão.

### Auditoria

- Injetar um sink para a autoridade/tabelas existentes ou aprovar explicitamente persistência compatível; definir transação em relação à operação auditada, eventos mínimos, resultado/falha, correlação, ator pseudonimizado, retenção e comportamento quando a auditoria falha.
- A implementação atual `LegacyAudit` não é durable nem substitui `user_access_audit` ou auditorias de domínio. O sink de SQLite Core é apenas laboratorial.

### OAuth operacional

- Manter provider desligado por omissão em laboratório e configuração/segredos na composição do host.
- Antes de declarar operacional: resolver a dupla guarda de state Core/Authlib e o replay concorrente num único desenho revisto; confirmar binding de state/nonce, validade/expiração, issuer, audience (incluindo regras `azp` quando aplicável), subject, assinatura via Authlib e redirect URI sob configuração real.
- Não contactar Google nem usar credenciais reais nesta entrega. O fluxo sintético não prova assinatura criptográfica ou comportamento do endpoint externo.

## Testes e limites

Testes dirigidos: **55 passaram** (`test_core_legacy_authorization`, `test_core_host_adapters`, `test_core_identity_oauth`, `test_callback`, `test_core_session_and_lab_audit`, `test_modular_dashboard_lab`).

Suite completa `python -m unittest discover -s tests -p 'test_*.py'`: **669 passaram, 17 ignorados**, zero falhas/erros. Não foram executadas operações reais. Sem alterações a OAuth operacional ou esquema.

## Entrega ao Inter

- Cherry-pick apenas o commit G46-F sobre a base integrada acordada; não fazer merge automático.
- Alterações próprias previstas: `core/legacy_adapters.py`, `tests/test_core_legacy_authorization.py`, este relatório.
- Preservar os contratos Core existentes. Não requer alterações a Loader, `core/plugin_distributions.py`, shell, templates, catálogo ou packages.
