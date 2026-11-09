# G49 Forge — handoff das rotas Core de autenticação

## Finalidade

`core.auth_routes.create_auth_blueprint()` separa os paths e a coordenação HTTP
de login/OAuth do bootstrap legacy. A factory preserva os URLs e métodos do
Dashboard, valida os destinos `next`, coordena início e callback OAuth e mantém
logout e CSRF ligados aos serviços fornecidos pelo host.

O módulo não importa `auth.py` nem `clients.py`, não lê configuração ou segredos,
não instancia provider ou store e não define uma nova autoridade de identidade.
O host regista o blueprint no lugar dos handlers legacy para os mesmos paths;
ambos não devem ser montados em simultâneo.

## Contratos e composição

O host injeta:

- `CoreOAuthFlow`, já composto com configuração OAuth, provider, resolver da
  identidade existente, state store, lifecycle de sessão e auditoria;
- serviço de identidade, lifecycle de sessão e guard CSRF do host;
- `AccountSelectionPort` quando ativa as rotas cliente. O port expõe
  `contexts()`, `current_context()` e `select(context_client_id, access_client_id)`
  sobre a sessão autenticada. Deve revalidar membership, delegação e estado da
  conta na autoridade existente; os IDs do browser são apenas seletores.

O template de login é injetável por `login_renderer`; o default é
`modular_login.html`. O renderer de seleção também é injetável e, por omissão,
usa `client_select_account.html`.

Rotas admin, disponíveis sem `AccountSelectionPort`:

- `GET /dashboard/login`
- `GET /dashboard/login/google`
- `GET /auth/google/callback`
- `POST /dashboard/logout`

Rotas cliente, montadas apenas com um `AccountSelectionPort` válido:

- `GET /dashboard/client/login`
- `GET /dashboard/client/login/google`
- `GET /auth/google/callback` — partilhada com o modo admin, selecionado pela
  sessão iniciadora;
- `GET /dashboard/select-account`
- `POST /dashboard/select-account`

A factory preserva `login_mode`, `login_target`, `client_target` e
`context_target` durante a coordenação. O `CoreOAuthFlow`/lifecycle continua a
ser responsável por estabelecer ou invalidar a sessão autenticada e rodar CSRF.
Não há uma política local paralela de permissões ou revogações.

## Estado OAuth e limites

Esta entrega **não liga uma store atómica ao host**. A factory recebe um flow já
composto e não substitui o wiring atual em `auth.py`; também não acrescenta
binding G48 entre state e transação. A composição operacional terá de fornecer e
validar separadamente uma store server-side com consumo atómico antes de adotar
estas rotas. A store falsa dos testes é apenas sintética e não demonstra essa
garantia operacional.

Os testes não contactam Google, não leem segredos ou configuração operacional,
não usam SQLite real e não provam revogação operacional. A revalidação de
membership/delegação pertence ao adapter do host atrás do `AccountSelectionPort`.

## Implementação, commits e testes

- Código: `core/auth_routes.py`, commit `9c19475`.
- Testes sintéticos: `tests/test_core_auth_routes.py`, commits `9c19475` e
  `e6acae5`.
- Ajuste de template modular por omissão e teste correspondente: commit
  `e6acae5`.
- Verificação executada: `unittest discover -s tests -p
  'test_core_auth_routes.py'` — 7 testes passaram, usando a venv existente da
  worktree G49 Inter, sem instalação de dependências.

Os sete casos cobrem:

1. paths/métodos legacy, login explícito e ausência de início OAuth ao abrir a
   página de login;
2. callback admin, destino interno permitido e rotação de CSRF após estabelecer
   a sessão;
3. callback cliente com várias contas, seleção pelo port e CSRF na seleção;
4. logout condicionado a identidade autenticada e token CSRF válido;
5. falha fechada quando as rotas cliente não têm port, e composição admin-only;
6. default `modular_login.html`, verificado com loader Jinja em memória.
7. rejeição da factory quando identity service ou lifecycle não são as mesmas
   instâncias injetadas no `CoreOAuthFlow`.

`auth.py` e `clients.py` permanecem intactos relativamente à base
`3ef09db72bc3d8255c83a051ff1b9d51a9bed243`. Nenhum template foi criado ou
alterado. O commit documental é separado; após o commit, espera-se a worktree
limpa.
