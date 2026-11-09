# G47-F — relatório Forge

## Âmbito

- Base confirmada: `b4c6623bed18eb088c853282b6bdc628d2f58705`.
- Branch/worktree: `feature/g47-core-identity` / `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-forge`.
- Extraída a composição do fluxo OAuth legacy de `auth.py` para `build_legacy_oauth_flow` em `core/legacy_identity.py`. A factory recebe provider, configuração, state store e `CoreServices` por injeção, valida os contratos requeridos e não seleciona fallback.
- `auth.py` mantém Authlib, credenciais/configuração operacionais, URLs e rotas; injeta explicitamente o state store que já usava. Nenhuma rota ou semântica operacional foi ampliada. Sem rede, Google, credenciais reais ou alterações em `core/oauth.py`, `core/oauth_lab.py`, Aegis, Nexus, Vega/Prism ou `docs/coordination/**`.
- `core/legacy_adapters.py` não precisou de alterações; Core API 1.1.0 e Plugin Manager mantidos.

## Testes

- `tests/test_g47_core_identity.py`: factory usa exatamente serviços/provider/store injetados; recusa state store ausente e contratos incompletos; teste lab usa `SQLiteLabOAuthStateStore` server-side e confirma consumo único; provider Authlib usa fake sem rede.
- `tests/test_callback.py`: regressão das rotas legacy, login/logout, callback sintético, autorização e falhas sanitizadas.
- `tests/test_core_host_adapters.py`: lifecycle e provider Authlib sintéticos.
- Testes dirigidos: **69 passaram**.
- Suite `python -m unittest discover -s tests -p 'test_*.py'`: **684 passaram, 17 ignorados**, zero falhas/erros.

## Limitações

- O fluxo OAuth legacy continua com o mesmo `SessionOAuthStateStore` e as mesmas garantias anteriores; não é apresentado como atómico contra callbacks concorrentes e esta alteração não o corrige. A factory não cria store por omissão. O fluxo de laboratório usa store server-side atómica explicitamente injetada.
- OAuth Google não foi ativado nem validado com rede/credenciais reais.

## Ficheiros

- `auth.py`
- `core/legacy_identity.py`
- `tests/test_g47_core_identity.py`
- `docs/core/G47-F-REPORT.md`
