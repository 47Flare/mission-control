# MC — Convites Google e seleção de contas

## Alterações

- Mantida a ativação de convite por Google com subject/claims verificados, state, sessão, CSRF e uso único do convite. A password local continua disponível apenas como alternativa recolhida; a tentativa local inválida não esconde o botão Google.
- O seletor de contexto mostra os nomes das contas em cartões verticais, iguais em desktop e mobile, sem expor navegação de uma conta antes de a escolher.
- Adicionada uma barra superior antes da seleção: marca Mission Control, link global «As minhas contas», identidade da sessão e logout. Não inclui pesquisa, dock nem links internos de conta ainda não selecionada.
- O nome/email da identidade cliente é obtido pelo backend para apresentação e só é mostrado para uma identidade cliente ativa.

## Validação

Testes focados de OAuth standalone, rotas Core, evolução de identidade e contexto de conta: 32 passaram. Templates Jinja e `git diff --check` passaram.

Suite integral local: 1.525 testes; 59 falhas, 21 erros e 24 ignorados. Inclui testes que tentam rede externa bloqueada pelo ambiente de laboratório e fixtures de plugins/providers indisponíveis. Este resultado integral não foi comparado com uma execução da base anterior e, portanto, não é usado como prova de regressão nem de ausência dela.

A jornada OAuth de callback foi exercitada com provider sintético e identidade verificada; não foi usado Google real. Não foi usada conta pessoal, cliente real, nem alterada associação real.

## Base e publicação

A implementação foi reaplicada sobre o commit Core `ec12e5f5f1ac5fe66cc0c5b304d6d40d1e4d1f24`, correspondente à release observada `atlas-mc-permissions-ux-02-ec12e5f`. O promotor Core oficial exige que o commit de origem esteja publicado na branch remota e presente em `origin/<branch>`; esta publicação ainda não foi executada.
