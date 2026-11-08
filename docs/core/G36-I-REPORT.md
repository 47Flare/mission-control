# G36-I — Desacoplamento do bootstrap

## Resultado

**Conclusão:** G36 acrescenta interfaces Core reutilizáveis para as transições de sessão e uma orquestração OAuth independente de fornecedor, demonstradas exclusivamente com dados e provider sintéticos. O Core modular pode compor explicitamente este fluxo no contexto Flask sem importar `auth.py`; não cria endpoints de autenticação nem inicia OAuth real.

**Não concluído:** o bootstrap legado continua predefinido; não foram migrados o login Google, callbacks, sessão operacional, inicializadores ou rotas do Dashboard. Não se declara independência completa, paridade com a publicação ou OAuth real migrado.

## Base e estado

- Branch: `integration/bo-g4`; base G35: `59269e6727e880cb0698c107f1f19d221ce21f50`; Core API `1.1.0`.
- A worktree estava limpa na base indicada antes das alterações G36.
- `G35-I-REPORT.md` e o mapa de dependências foram consultados. Não foi localizado artefacto separado `G35-A`; não se atribui um parecer independente não disponível.
- `FLAREBO_BOOTSTRAP=legacy|modular` e o default `legacy` não foram alterados.

## Alterações

| Ficheiro | Alteração | Limite |
|---|---|---|
| `core/contracts.py` | Completa `SessionLifecycleService`: estabelecimento, rotação CSRF, renovação, expiração e invalidação. | Contrato, sem alterar sessões operacionais. |
| `core/legacy_adapters.py` | `LegacySessionLifecycle` aceita callbacks host-owned explícitos para estabelecer identidade e renovar; sem callback, falha fechada. | Não infere o formato de sessão de `auth.py`. |
| `core/session_lab.py` | Lifecycle sintético com cookie Flask assinado, TTL, renovação, expiração, rotação CSRF e revogação. | Revogação process-local, apenas laboratório. |
| `core/oauth.py` | Configuração HTTPS, contratos de provider/state/resolver, state/nonce de uso único e limitado, validação de identidade, sessão e auditoria sanitizada. | Sem provider Google, validação criptográfica ou rede. |
| `core/dashboard.py` | Aceita flow OAuth só por injeção explícita; valida a interface antes da inicialização dos plugins. | Não regista rotas nem ativa OAuth por omissão. |
| `tests/test_core_identity_oauth.py` | Testes sintéticos de composição, login, state/nonce, renovação, expiração, logout, revogação, falhas e auditoria. | Provider falso; não prova OAuth Google. |
| `docs/core/DEPENDENCY_MAP.md` | Matriz G36 de responsabilidades, paridade e bloqueios. | Documento técnico. |

## Inventário do bootstrap e destino

| Responsabilidade atual em `auth.py` | Destino Core/plugin | Situação G36 |
|---|---|---|
| Criação Flask, registo de módulos e rotas | Factory modular e Plugin Manager | Composição disponível; `auth.py` continua a criar a aplicação predefinida. |
| Configuração e segredos | `CoreConfig`, `SecretProvider`, host composition | Contratos existem; carregamento operacional permanece legado. |
| Identidade e contexto | `IdentityService`, resolvers de cliente/alojamento | Portas Core; adapters ainda delegam em `clients.py`. |
| Permissões, memberships, delegações e revogações | `AuthorizationService`, `DelegationService` | Reutilizam autoridade em `clients.py`/`support.py`. |
| Login, logout e ciclo de sessão | `SessionLifecycleService` | Contrato completo e adapter sintético; transições legacy exigem callbacks explícitos. |
| OAuth | `CoreOAuthFlow` e `OAuthProvider` | Orquestração simulada; Google real, callback e endpoints não migrados. |
| CSRF | `SessionCSRF` e guard Core | Mantém proteção nas rotas Core/plug-in; G36 não adicionou endpoints auth. |
| Auditoria | `AuditSink`, `SQLiteLabAuditSink` | Eventos sintéticos enviados por injeção; sem persistência operacional. |
| Inicialização de schemas/módulos | Host e plugins, numa fase futura | Chamadas e inicializadores continuam no bootstrap legado. |

## Validação

- Suite completa por `dev/test.ps1`/runner G9.3: **578 executados, 561 aprovados, 17 ignorados, 0 falhas/erros**.
- Os 17 skips mantêm a classificação anterior: 10 testes Filer dependentes de Linux e 7 testes Email suspensos para reconciliação; não contam como aprovados.
- Python 3.12 da `.venv`, isolamento `-I`; runner bloqueou rede, processos externos e SQLite fora da pasta temporária.
- A suite cobre os novos testes G36 e os testes existentes de Core-only/quatro plugins, plugins ausentes/desativados, CSRF, autorização, isolamento, delegações/revogação, falha de inicialização, colisões, C7.1-F2, Filer HMAC v2 e gates Maily/Ticker/SQL.
- Sem Google OAuth, Stalwart, MariaDB, CTs, credenciais reais ou dados de clientes.
- `git diff --check` será confirmado antes do commit.

## Segurança, compatibilidade e limites

- `auth.py` não foi alterado. A factory modular mantém plugins vazios por omissão e não importa o bootstrap legado. A variável de seleção e o default não mudaram.
- O provider é injetado e confiável. Uma implementação real ainda tem de validar assinatura, audience, issuer, nonce e regras do Google. G36 não implementa OAuth real nem rotas HTTP de login/callback/logout/renew.
- State é de uso único, com validade configurável limitada a 30–900 segundos. URL e issuer exigem HTTPS. Erros externos são sanitizados; eventos contêm hash do ator, não subject, código, nonce ou token.
- A sessão sintética é cookie assinado; a revogação é process-local, não distribuída nem durável. Não é apropriada a produção.
- `SQLiteLabAuditSink` é injetado em teste com SQLite temporária. Não foi associado a schema operacional nem oferece transação conjunta com a sessão.
- C7.1-F2 continua coberto por testes sintéticos. Filer HMAC v2 é testado; SQL provider, transportes/worker Ticker, escritas Maily/Stalwart e adaptadores operacionais Filer continuam bloqueados pelas travas existentes.

## Dependências restantes

1. Ligar identidade e sessões às regras atuais sem criar stores paralelas; sessões de cliente dependem de associação, versão e contexto.
2. Implementar provider Google no host com gestão segura de segredos e validação criptográfica; só depois registar endpoints com CSRF e autorização.
3. Definir auditoria durável e consistente para expiração passiva/revogação, com garantias transacionais e retenção.
4. Migrar rotas, navegação e inicializadores de `auth.py` evitando registos duplicados e preservando consumidores.
5. Completar testes Linux Filer; os 10 skips Linux continuam pendentes.

O manifesto `G36-integration-manifest.json` regista a base, os ficheiros, hashes Git/SHA-256, classificação e limitações. O commit será local, sem push ou publicação.
