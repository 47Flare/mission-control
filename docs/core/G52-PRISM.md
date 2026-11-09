# G52 Prism — comparação HTTP de journeys de autenticação

## Âmbito e método

`tests/test_g52_auth_parity_journeys.py` exercita Flask test clients para a app
legacy montada por `auth.py` e a composição modular de `create_modular_dashboard_app`.
As provas usam apenas uma fixture de identidade sintética, sessões Flask de teste
e o provider `oauth.example.invalid`; não há Google, chamadas externas, contas ou
credenciais reais. As observações são comparadas com `compare_auth_evidence`,
que mantém status, marcadores de conteúdo, presença da rota, CSRF, autorização,
transição de sessão e efeitos em dimensões separadas.

## Journeys observadas

- Callback sem modo de login: resposta HTTP e eventual limpeza de sessão em cada
  bootstrap.
- Callback após início de login sem `state`.
- Callback com `state` adulterado depois de um início sintético.
- Callback com `state` emitido e sem `code`.
- Callback válido admin: ambas as apps começam o fluxo sintético e recebem um
  callback com o `state` emitido e um código sintético. O resolver da fixture
  produz uma identidade superadmin artificial; ambos respondem com redirect
  303. O teste confirma separadamente status e rota presente nos dois lados.
- App modular criada sem composição de auth: a rota callback não está montada e
  o pedido responde 404.

As rotas legacy são exercitadas com o header sintético de proxy esperado pelo
harness. Os valores de state não são gravados, impressos nem incluídos na
comparação; só se guarda se a sessão mudou.

## Diferenças e limites

Os casos de state inválido no lado legacy usam um adapter falso local que devolve
`invalid_state` ou `invalid_code`; não validam a implementação operacional do
provider legacy. O lado modular usa o `CoreOAuthFlow` sintético e o seu state
store de sessão. No callback válido, o mesmo Core flow/provider sintético é
injetado na rota legacy e usado pela composição modular. Portanto, a jornada
válida compara o encaminhamento HTTP e a transição de sessão sob o mesmo flow
artificial, não prova equivalência dos providers OAuth, protocolo Google,
claims, rotação/revogação operacional, nem configuração de deployment.

Não se testa callback válido para cliente, seleção de conta ou memberships reais.
A comparação reporta cada observação e diferenças sem concluir paridade total.
Não foram alterados handlers, policies, `auth.py` nem o comparator partilhado.

## Validação

- Teste dirigido: `test_g52_auth_parity_journeys.py` — 2 testes aprovados.
- Suite G9.3 (`dev/test.ps1`): 816 executados, 799 aprovados, 17 ignorados,
  0 falhas/erros. Os 17 skips continuam pendentes (10 dependem de Linux Filer,
  7 são testes Email legados desativados).
- Ambiente: Python 3.12.14, `.venv` própria da worktree e wheelhouse offline;
  dados e identidade sintéticos.

