# SQL Manager — integração com o layout Mission Control

## Plano e compatibilidade

- Plugin Contract: v1.0.
- Core API: 1.1.0.
- Resource Registry: v1, sem alterações a tipos ou scopes.
- Base de código: SQL Manager 0.7.13 (`fix/sql-manager-claims-window`, base `afc0ff8`); distribuição desta integração: 0.7.14.

As páginas de conteúdo do plugin herdam `client_base.html`, o layout partilhado e pertencente ao Core. Este é o padrão já utilizado pelos plugins Activity e Servers/Hosting no mesmo Core. O template fornece identidade Mission Control, tema, pesquisa, dock, launcher, navegação de conta e preferências. O plugin fornece apenas o conteúdo central e uma folha CSS específica, carregada no conteúdo e limitada ao namespace `.sql-manager`.

Não há alteração ao Core, Gateway, broker, autenticação, autorização, CSRF ou fluxo phpMyAdmin. Os endpoints e políticas backend existentes mantêm-se inalterados. O shell já disponibiliza o contexto de navegação autorizado do Core através de `dashboard_shell_tools`.

## Superfícies abrangidas

- Página principal `/sql-manager`.
- Administração `/sql-manager/admin`.
- Seletor de conta Superadmin.

As páginas protegidas do Gateway/phpMyAdmin continuam a ser aplicações externas e não herdam o shell do Dashboard.

## Verificação

Os testes de regressão devem confirmar que cada página SQL herda uma única estrutura HTML do Core, mantém a pesquisa e dock globais, apresenta o destino SQL no catálogo de navegação autorizado e não define regras globais de `body`, `:root` ou `.dock` na folha do plugin.
