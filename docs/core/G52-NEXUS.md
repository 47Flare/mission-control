# G52 Nexus — composição Core-only de contexto de conta

## Alteração

`create_modular_dashboard_lab_app` aceita agora `core_only_auth=True`, opção fechada por omissão e válida apenas em conjunto com `enable_synthetic_auth=True` e uma `synthetic_oauth_flow_factory` explícita do host. Este caminho monta o host Core sem Dashboard/portal legacy e passa o fluxo e `LegacyAccountSelection` à factory existente, que regista `core.auth_routes`. Não há endpoints de autenticação/seleção reimplementados em `dashboard_lab.py`. O adapter continua a delegar identidade, membership, grants, selector e revogação em `clients.py`.

A composição legacy existente mantém o valor por omissão e não recebe rotas ou comportamento novos. O caminho Core-only não instala `lab_auth` em paralelo, evitando colisões; o host injeta um fluxo sintético compatível com o contrato Core. Não liga OAuth real, não consulta serviços externos e não cria uma autoridade de identidade ou permissão paralela. As rotas de seleção Core exigem identidade cliente sintética e CSRF em POST.

## Evidência

`tests/test_g52_account_context_dashboard_lab.py` exercita com Flask test client: recusa da opção sem auth/flow sintético explícito; composição legacy inalterada por omissão; confirma endpoints `core_auth` fornecidos pelo blueprint Core; login/callback com fake flow sintético de teste; página de contas delegadas; recusa de CSRF inválido; mudança de contexto com rotação CSRF; e revogação de membership reflectida no pedido seguinte.

Fixtures vêm de `test_panel.py` e usam SQLite temporária sintética. Não há Google, dados de clientes, serviços, CTs ou alterações operacionais.

Validação nesta worktree: teste dirigido 2/2; suite `dev/test.ps1` 816 executados, 799 aprovados, 17 ignorados, 0 falhas/erros. Os 17 ignorados continuam separados: 10 requerem Linux Engine e 7 pertencem ao Email legacy.

## Limites

Este caminho prova composição e transições de sessão no laboratório. O fake flow de teste não prova segurança criptográfica de OAuth/state store, callback Google, paridade funcional integral, autorização de handlers operacionais nem prontidão de publicação. A opção Core-only é um host de laboratório isolado e não substitui o Dashboard legacy.
