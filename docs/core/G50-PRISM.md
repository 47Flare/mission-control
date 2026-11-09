# G50 Prism — matriz sintética dos percursos de autenticação Core

## Âmbito e método

O comparador `compare_auth_evidence` emparelha os percursos por journey, método,
caminho, perfil e contexto. Reporta separadamente presença de rota, status e
conteúdo HTTP, CSRF, autorização, transição de sessão e efeitos sintéticos.
Chaves duplicadas são erro explícito. Fixtures sanitizadas não contêm tokens,
state OAuth, dados pessoais nem respostas reais de provider.

## Cenários representados

As fixtures cobrem página e início de login admin, callback, seleção de conta
cliente e logout. A comparação idêntica declara cinco casos `unchanged`, mas
isso valida apenas o contrato do comparador e os exemplos artificiais; não é
prova de paridade dos handlers ou de OAuth real.

Um cenário derivado sem blueprint Core omite rotas de início/callback; um
cenário sem port de seleção omite a seleção de conta. O resultado conserva esses
casos como `missing_modular`/`not_verified`, sem tratá-los como equivalentes.

## Limites / gaps

- Não foram exercitadas apps Flask reais nem transições de sessão efetivas; os
  valores são evidência declarada nas fixtures sintéticas.
- Não se verifica provider OAuth, state, binding, callback válido/inválido,
  revogação, cookies, mensagens HTML, nem validação de membership/delegação.
- CSRF e autorização são comparados como outcomes de cada observação. Cobertura
  negativa e estados de sessão reais continuam pendentes para integração.
- Nenhum handler, policy, fixture G48, serviço, publicação ou dado operacional
  foi alterado/accedido.

## Validação

Com a venv G50 local criada offline a partir da wheelhouse, executou-se
`python -m unittest test_g50_auth_parity -v`: **3 testes passaram**. A fixture é
deliberadamente sintética e não deve ser citada como execução de autenticação.
