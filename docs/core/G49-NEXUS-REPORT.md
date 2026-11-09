# G49 — Extração do catálogo legacy

## Âmbito

- Branch: `feature/g49-module-extraction`
- Base: `3ef09db72bc3d8255c83a051ff1b9d51a9bed243`
- Alteração exclusivamente local; sem push, publicação, dados reais ou serviços externos.

## Alterações

- Extraídos para `core/legacy_modules/legacy_catalog.py` os mapas de políticas por rota/método, os 13 registos declarativos de blueprint, IDs, dependências, substituições por plugins, fontes obrigatórias e regras de seleção/validação.
- `legacy_dashboard_composition.py` mantém a fachada e os nomes existentes (`_ROUTES`, `_MODULES`, `_configured_modules`, `_validate_selection`, entre outros), importando os objetos/funções do módulo novo. A montagem e o lifecycle dos handlers não foram movidos.
- Adicionados testes em `tests/test_g49_legacy_catalog.py` para hashes canónicos da metadata do SHA base, aliases da fachada, seleção predefinida/vazia, IDs duplicados/desconhecidos/inválidos, dependências, substituições e aplicação das policies na composição Flask.
- `auth.py`, handlers, templates e inicializadores não foram alterados.

## Verificação

- Comparação AST/JSON canónica dos mapas com a worktree-base G49: os sete digests (routes, modules, fontes Core/obrigatórias, IDs, substituições e dependências) coincidem exatamente.
- A `.venv` própria foi criada nesta worktree pelo `dev/setup.ps1`, CPython 3.12.14 e wheels da wheelhouse local `win-amd64-cp312`, sem rede; `pip check` passou.
- `dev/test.ps1` executou o runner G9.3 com a suite completa: **754 executados, 737 aprovados, 17 ignorados, 0 falhas/erros**. Os testes G49 de equivalência, seleção, dependências e composição passaram.
- A primeira execução revelou que o teste de composição precisava de consultar as policies de resources/domains no catálogo especializado existente. O teste foi ajustado; a segunda execução completa passou.
- `ast.parse` e `git diff --check` passaram.

## Limites

Os 17 testes ignorados são os testes condicionais já descritos pela suite. A venv é local e ignorada pelo Git; não foi usada a venv de integração, nem houve acesso a dados ou serviços reais.
