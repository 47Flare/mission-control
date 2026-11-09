# G51 — Evidência HTTP de autenticação modular

## Resultado

G51 acrescenta provas HTTP sintéticas para a selecção de conta Core, a observação dos percursos de autenticação nos dois bootstraps e o isolamento do OAuth state de laboratório. As entregas foram integradas selectivamente; nenhum handler, policy, configuração operacional ou módulo de aplicação foi alterado.

- Branch: `integration/g51-continuum`.
- Worktree: `C:/Users/Montas/Documents/47flare/worktrees/integration-bo-g51-inter`.
- Base funcional G50: `4ef013bd65a9d59baf96711f03ad020fab8db18a`.
- Entregas integradas: Prism `aa2719237d24be815019f252a28769ba97b6d6ba`; Aegis `c0954c9154932c664a8e920c35adcf9eba7e0261`; Nexus `dcdcda816f3f566af9d036a393d00ab39d7be75a`.
- Integrações centrais: `770276b5f6f37745ee1dba783922e2ed81790372`, `361c7ae650302b1121b355e62db58af8516acba0`, `8cfc76bd5077ec695dd0ff6acc9a59f3817c0274`.
- Suite central `dev/test.ps1`: **814 executados, 797 aprovados, 17 ignorados, 0 falhas/erros** (exit code 0).
- `git diff --check`: aprovado antes do fecho documental.

## Âmbito e alterações

| Frente | Evidência adicionada | Limite demonstrado |
|---|---|---|
| Prism | `tests/test_g51_auth_http_parity.py`, `docs/core/G51-PRISM.md` | Test clients Flask para páginas admin/cliente, início, callback sem state, seleção de conta e logout Core. Não demonstra callback OAuth válido nem transações equivalentes de seleção/logout legacy. |
| Aegis | `tests/test_g51_oauth_lab_isolation.py`, `docs/core/G51-AEGIS.md` | Isolamento de states entre sessões, callback sintético único, replay recusado e falha sanitizada da store no bootstrap laboratorial. Não liga a store ao OAuth operacional. |
| Nexus | `tests/test_g51_account_context_http.py`, `docs/core/G51-NEXUS.md` | Rotas Core exercitam `LegacyAccountSelection` com identidade/membership SQLite sintéticas, CSRF, spoofing, inactivação e revogação entre pedidos. O adapter continua sem injecção automática na composição Dashboard. |

As três entregas foram revistas por commit/path e integradas sem merge integral. Os seis ficheiros especializados correspondem byte a byte aos commits de origem aprovados; os blobs e SHA-256 estão no manifesto G51. Não foram alterados `auth.py`, `clients.py`, handlers de domínio, policies, bootstrap operacional ou configuração de serviços.

## Testes e ignorados

Execução consolidada em Windows, Python 3.12.14, venv G9.3 local e dados sintéticos: **814/797/17/0**. Os 17 ignorados permanecem pendentes: 10 testes que requerem Linux Engine/Filer e 7 testes Email legacy. Não são contados como aprovados. As três frentes também executaram os respectivos testes dirigidos; Nexus corrigiu apenas o token CSRF sintético da fixture após duas falhas iniciais, e a sua suite final passou 808/791/17/0.

Não houve acesso a Google, Stalwart, MariaDB, CTs, serviços externos, credenciais ou dados reais. Não foram executadas migrations operacionais, workers, publicação ou push.

## Parecer técnico do Inter

**GO condicionado para desenvolvimento local e validação sintética.** G51 fecha evidência HTTP concreta para os casos descritos, sem alterar o runtime. Não prova OAuth operacional, membership real, persistência multi-instância, paridade integral de autenticação, substituição do Dashboard ou prontidão de publicação. A integração automática da port de account selection e o callback OAuth válido comparado entre bootstraps continuam por resolver.

G50 permanece preservada e imutável. A candidata G51 deve ser congelada num SHA final depois do commit deste relatório/manifesto e submetida a auditoria Seth read-only.
