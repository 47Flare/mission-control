# G49 Vega — template de login modular

## Entrega

- Commit do template e teste: `f439f05` (`Add modular login template`).
- Template: `templates/modular_login.html`.
- Teste: `tests/test_g49_modular_login_template.py`.

## Contrato do template

O template espera estes valores no contexto Jinja:

| Nome | Uso |
| --- | --- |
| `role` | `admin` apresenta a área de administração; `client` apresenta a área de cliente e seleciona o respetivo início de sessão existente. |
| `target` | Destino de continuação após autenticação. É apresentado como texto escapado pelo Jinja e passado como parâmetro `next` codificado na URL do endpoint. |
| `language` | `en` apresenta inglês; qualquer outro valor apresenta português de Portugal (`pt-PT`). |

O botão aponta para os endpoints existentes `google_login` e `client_google_login`. Não foi criado qualquer endpoint nem JavaScript OAuth.

## Interface e acessibilidade

- Inclui texto em português e inglês para os dois papéis.
- Respeita a preferência de tema claro/escuro do sistema.
- Usa `main` e `h1` semânticos, associação `aria-labelledby`, foco de teclado visível e apresentação responsiva do `target`.
- O valor de `target` é escapado na apresentação e codificado pela geração de URL do Flask.

## Teste e integração pendente

Resultado: **4 testes passaram** em `tests.test_g49_modular_login_template`, com fixture Flask sintética e endpoints locais de teste.

Na altura desta entrega, `core/auth_routes.py` ainda não existia nesta worktree. A factory da Forge tem de integrar e usar `templates/modular_login.html`, fornecendo `role`, `target` e `language`; a fixture isolada não valida essa integração.

Não foram alterados `templates/login.html`, `auth.py` nem rotas.
