# G53 — Evidência Aegis de isolamento do contexto de cliente

## Âmbito

Este relatório acompanha `tests/test_g53_client_context_isolation.py`. A prova usa a factory de laboratório Core-only, SQLite temporária e fixtures sintéticas de `test_panel`; não inicia OAuth real nem contacta serviços externos.

## Cenários

- Duas sessões Flask independentes autenticam a mesma identidade sintética e selecionam contas diferentes. Cada sessão deve manter o seu próprio par `context_client_id`/`access_client_id`, e a landing `/dashboard/client/` deve mostrar apenas o nome do contexto selecionado.
- A membership da conta selecionada é revogada depois do POST de seleção e antes do GET da landing. A resposta não pode conter o nome da conta e o selector obsoleto deve ser removido da sessão.
- É criada uma delegação sintética de `CA` para `CB`, seleciona-se o contexto delegado `(CB, CA)`, e a delegação é removida antes da landing. O contexto anterior não pode ser renderizado e o selector tem de ser limpo.

## Interpretação

Os testes demonstram isolamento de cookies/sessões e revalidação do contexto através da autoridade `clients.py` no fluxo local. Não demonstram equivalência do OAuth Google, segurança de cookies em browsers reais, persistência distribuída, concorrência entre workers, nem comportamento de memberships ou delegações reais. A aceitação de um status de erro ou de uma página sem contexto após revogação é intencional; o requisito de segurança é não devolver conteúdo do contexto revogado e não manter o selector na sessão.

## Execução e resultado

Preparação verificada: venv local CPython 3.12.14 criada com a wheelhouse offline G9.3; instalação das 18 dependências concluída e `pip check` sem dependências quebradas. `py_compile` do teste e `git diff --check` passaram. A fixture foi corrigida no commit `4b849635c4fd61736d7302f1cf3fb4c23c517d79` para preencher `created_by`, obrigatório no schema sintético.

Os testes HTTP não foram executados na branch de origem G52, que não contém a rota Core-only `/dashboard/client/`. Após a integração Nexus, os três testes Aegis passaram na suite central G53: 827 executados, 810 aprovados, 17 ignorados e zero falhas/erros. Os ignorados continuam pendentes e não contam como aprovados.
