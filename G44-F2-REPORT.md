# G44-F2 — Operação Core independente

## Estado e commits

- Base confirmada: `0b1ad93229f64e76a05e6c3ea66163ba2d0d22a8` (G44-F).
- Commit desta evolução: a registar após validação final.
- Branch: `feature/g44-core-host`; sem push nem publicação.
- Testes locais exclusivamente sintéticos; sem chamadas Google, credenciais reais ou serviços operacionais.

## Matriz antes/depois

| Responsabilidade | Antes | Depois | Ainda depende de |
|---|---|---|---|
| Transições de sessão | Lógica repetida no adapter legacy e em `LabSessionLifecycle`; writer/renewer no bootstrap | `HostSessionLifecycle` executa establish/renew com rollback, rotação CSRF, expire/invalidate; `LegacySessionLifecycle` e `LabSessionLifecycle` herdam as transições | Writers de host continuam a representar formatos/políticas existentes |
| Escrita de identidade legacy | `_write_legacy_identity` em `legacy_dashboard_composition.py`, lifecycle incompleto em `auth.py` | `write_legacy_identity` no Core valida Identity, consulta a tabela atual `user_identities`/`users` e escreve as mesmas chaves `admin_sub`, `user_id`, `identity_id`; callback e logout usam lifecycle montado pela composição | `clients.py` continua autoridade das contas e membership |
| Renovação legacy | `_renew_legacy_session` no bootstrap | `renew_legacy_session` no Core revalida `LegacySessionIdentity` antes de renovar cookie | Cookie continua assinado, sem revogação server-side global |
| Laboratório modular | lifecycle sintético próprio implementava todas as transições | `LabSessionLifecycle` só fornece writer/renewer e herda transições/CSRF/rollback do mesmo Core | Apenas fixture de laboratório, TTL artificial e DB sintética |
| Identidade atual | `LegacySessionIdentity` usada por composição modular/legacy | Continua o serviço partilhado por ambos; nenhum store ou autoridade nova | Consultas, revogação de user/session version e membership continuam em `clients.py` |
| Seleção de conta/delegações | `set_user_context`, `user_contexts` e policy checks em `clients.py` | Sem duplicação: caminhos Core chamam os mesmos handlers/serviços; troca de contexto já roda CSRF pelo lifecycle injetado | Lógica transacional e decisões permanecem em `clients.py` |
| OAuth Authlib | Adapter aceitava userinfo como dict genérico no fluxo Core | `AuthlibGoogleProvider` só retorna `VerifiedOAuthIdentity` depois do caminho Authlib com `id_token` e validação de issuer/subject/nonce/email_verified; Core rejeita dict arbitrário | OAuth operacional legacy continua no callback Authlib original; CoreOAuthFlow é testado sinteticamente e não está ligado ao Google real |
| Auditoria | Core flow já auditava eventos; fluxo legacy mantinha callbacks próprios | Eventos Core continuam através de `AuditSink`; políticas e eventos operacionais legacy sem alteração | Auditoria operacional de login/logout e permissões permanece nos handlers/esquemas atuais |

## Responsabilidades extraídas de `auth.py`/bootstrap

- Escrita da identidade no cookie canónico e renovação legacy saíram de `legacy_dashboard_composition.py` e passaram para `core/session_lifecycle.py`.
- O bootstrap continua a montar as rotas e a registar o lifecycle Core; as rotas públicas de login, callback, seleção e logout não mudaram.
- `auth.py` não contém writer paralelo de identidade nem constrói outra policy de sessão.
- Transições comuns (establish/rollback, renew/CSRF, invalidate/expire) existem apenas em `HostSessionLifecycle`; os writers sintéticos/legacy tratam só da composição da identidade e TTL que já tinham.

## Implementações partilhadas comprovadas

- Bootstrap legacy: lifecycle criado por `legacy_session_lifecycle()` e disponibilizado em `CoreServices.sessions`/`app.extensions`.
- Modular normal: `LegacySessionLifecycle` herda a implementação Core.
- Modular sintético: `LabSessionLifecycle` herda os mesmos métodos Core e injeta writer/renewer de fixture.
- Testes verificam identidade do método de classe partilhado e exercícios funcionais de login, renew, expire, logout, CSRF, state/replay e políticas de cliente em fixtures.

## Imports/dependências removidas ou reduzidas

- Removidos `_write_legacy_identity` e `_renew_legacy_session` de `legacy_dashboard_composition.py`; o módulo importa `legacy_session_lifecycle` do Core.
- O adapter legacy eliminou a implementação própria das transições e herda `HostSessionLifecycle`.
- `core/oauth.py` deixou de converter dicts arbitrários em claims verificados.
- `auth.py` deixou de instalar lifecycle simplificado próprio; consome o lifecycle instalado pela composição Core.

## Limitações e funcionalidades exclusivamente legacy

- `clients.py` continua autoridade única para Google account binding, sessão legada, membership ativa, revogação por `session_version`, contexto de conta, seleção, delegação, autorização e revogação de permissões. Não foram duplicadas regras nem alterados schemas.
- Rotas Google operacionais ainda usam o callback Authlib legacy porque esse fluxo contém allow-list do admin, binding do cliente e seleção de conta. Ligar CoreOAuthFlow sem redesenho criaria dois state stores simultâneos (Authlib e Core); OAuth real permanece desativado no runner de laboratório e não é declarado concluído.
- Cookies assinados são persistidos pelo browser. `HostSessionLifecycle` não é revogação global nem garante concorrência/consumo atómico; revogação efetiva continua apoiada pelas revalidações da DB existente. Não foi acrescentada store operacional.
- Logout invalida o cookie apresentado; não revoga cópias roubadas de cookie no servidor. A rotação CSRF protege o novo contexto do browser.
- OAuth de laboratório usa state SQLite sintético atómico; testes unitários também cobrem a store sequencial de sessão, não indicada para operação concorrente.
- Auditoria Core só usa o sink injetado. Não movi eventos legados nem alterei tabelas porque isso exigiria migração de autoridade/esquema.

## Testes

- Suite completa: `python -m unittest discover -s tests -p 'test_*.py'` — **636 passed, 17 skipped**, zero falhas.
- Inclui testes dirigidos para legacy/modular, ciclo de sessão, login sintético, logout, expiry/renewal, seleção de conta, delegação, revogação, isolamento de clientes, CSRF, OAuth inválido/state/replay/provider failures, rollback e falha do Plugin Manager.
- `git diff --check` executado antes do commit.

## Instruções de integração para Inter

1. Fazer cherry-pick do commit G44-F2 depois de G44-F (`0b1ad93`), sem merge automático.
2. Os ficheiros tocados são `auth.py`, `legacy_dashboard_composition.py`, `core/authlib_google.py`, `core/lab_auth.py`, `core/oauth.py`, `core/session_lifecycle.py`, `tests/test_core_host_adapters.py`, `tests/test_modular_dashboard_lab.py` e este relatório.
3. O ficheiro comum `legacy_dashboard_composition.py` pode conflituar com o trabalho do Loader. Resolver preservando a chamada `legacy_session_lifecycle()` e as alterações de montagem staged do Inter; não copiar a composição inteira.
4. Nenhum ficheiro proibido de Plugin Distribution/Loader, plugin especializado, shell ou template foi editado.
5. Manter OAuth real sem ativação até desenhar uma única estratégia de state entre Authlib e Core e validar as políticas operacionais com fixtures e revisão específica.
