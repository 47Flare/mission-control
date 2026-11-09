# G50 Vega — redirecionamento para login Core

## Alteração

No endpoint `/dashboard/`, a shell modular verifica se existe uma rota GET `/dashboard/login`. Se existir e não houver identidade autenticada, redireciona para essa rota. Se não existir, mantém a resposta anterior `401` com a indicação de que as rotas de autenticação devem ser fornecidas pelo host.

As identidades autenticadas continuam na shell modular, incluindo Superadmin e cliente. A alteração não modifica autorização, sessão ou CSRF. O template usa o idioma fornecido, com português de Portugal como valor predefinido.

## Testes

`tests/test_g50_dashboard_login.py` cobre a rota montada e ausente, mais o acesso sintético autenticado de Superadmin e cliente. Não utiliza provider externo.

## Âmbito

Alterados apenas `core/dashboard_shell.py`, `templates/dashboard_modular.html`, este teste e este documento. Não foram alterados `core/auth_routes.py`, OAuth, store, catálogo de clientes ou serviços.
