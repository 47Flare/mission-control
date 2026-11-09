# G53 — Evidência HTTP da landing de cliente

## Âmbito

Este relatório acompanha `tests/test_g53_client_home_http_evidence.py`, que usa exclusivamente a fixture local de `test_panel`, SQLite sintética e um fluxo OAuth finito falso. Não há chamadas a Google, serviços externos, CTs ou dados reais.

O teste percorre por HTTP o início de sessão sintético, callback, escolha de contexto com CSRF, redirecionamento e resposta da landing `/dashboard/client/`. Verifica que a resposta identifica o contexto delegado selecionado, apresenta a ligação de mudança de conta e não revela o nome da conta de origem no marcador do contexto. Também verifica que a rota não devolve uma landing HTTP 200 a um visitante anónimo ou a uma identidade Superadmin.

## Evidência de base e resultado esperado

Na base G52 (`ae6043d7d64a4b2db6088fd42251f64acf50bf3c`), a seleção Core grava o contexto validado e responde `303` para `/dashboard/client/`, mas o bootstrap Core-only não monta esse handler. O resultado esperado depois da correção G53 é HTTP 200 para o cliente autenticado com contexto válido, reutilizando a shell modular existente; um CSRF inválido deve continuar a receber 403 e identidades sem perfil de cliente não devem receber a página.

## Execução e resultado

Ambiente: Windows, Python 3.12.14, `.venv` própria preparada com a wheelhouse offline G9.3. Na base G52, o teste dirigido executou 2 casos e observou 2 respostas HTTP 404 em `/dashboard/client/` (visitante anónimo e cliente após seleção), confirmando a lacuna. Na integração G53, ambos passaram; a suite central executou 827 testes, com 810 aprovados, 17 ignorados e zero falhas/erros. Os 17 ignorados continuam pendentes, não aprovados.

O teste é deliberadamente um contrato de regressão: a falha na base G52 é evidência da lacuna, não um motivo para enfraquecer as assertions. Passa na central com a implementação Nexus G53.

## Limites

Esta evidência demonstra o comportamento HTTP sintético da composição Core-only. Não demonstra equivalência integral com o portal legacy, funcionamento OAuth operacional, acesso a serviços, nem aprovação de publicação. A revogação concorrente e o isolamento de contexto são cobertos separadamente pela frente Aegis.
