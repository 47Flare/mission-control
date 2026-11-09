# G62 — Relatório de utilização independente do SDK

## Âmbito e fontes consultadas

O plugin foi desenvolvido como exercício independente usando apenas `docs/core/PLUGIN_SDK_V1.md`, o README, `pyproject.toml`, package e manifesto do exemplo público, `sdk/build_example.ps1`, `sdk/requirements-build.txt` e os dois harnesses públicos de instalação/ausência. Não foi consultado `core/`, `auth.py`, testes internos, relatórios de auditoria ou commits históricos. O harness local segue a interface de host demonstrada nesses materiais e não inspeciona a implementação do Core.

## Resultado

- Distribuição: `47flare-independent-demo`, versão `1.0.0`.
- Plugin ID/entry point: `independent-demo`.
- Core API: `1.1.0`.
- Rotas: `GET /independent-demo` (`independent-demo:view`) e `POST /independent-demo/action` (`independent-demo:manage`).
- O package não importa módulos Core; o host fornece um `PluginDistributionSpec` explícito e decide os IDs ativos.
- Factory/lifecycle, manifesto, catálogo/menu, teste HTTP de autorização e CSRF, configuração de host e build estão incluídos.

## Build e instalação

Python 3.12.14, setuptools 84.2.1 e wheel 0.48.0. O build usa `--no-index --no-deps --no-build-isolation`, `SOURCE_DATE_EPOCH=1704067200` e saída externa à worktree. A primeira wheel independente do commit `811f019` tinha hash `0b82d728869e0560a3b76b086161f3e5bc70bc5f13a377dff5ecf19504a4c1ef`; durante a integração, a dependência Flask foi fixada a `2.2.5` para corresponder ao lock G9.3 e o builder recebeu suporte a versões. Dois builds por versão da fonte integrada produziram hashes idênticos:

- `47flare_independent_demo-1.0.0-py3-none-any.whl` — SHA-256 `a4f13619f3cfb0b7cae633654450e8a699c64030096f153fd49e344b6d2c8ff9`.
- `47flare_independent_demo-1.1.0-py3-none-any.whl` — SHA-256 `b0037b39a090efcaf5b09072511c4532a8fb21bbabec30541f18a2d66680cdb7`.

Os dois hashes repetiram-se nos diretórios de build `wheel-v1-pin`/`wheel-v1-pin-repeat` e `wheel-v2-pin`/`wheel-v2-pin-repeat`. O hash inicial acima pertence à fonte pré-adaptação e não corresponde às wheels integradas.

Instalação efetuada numa venv descartável em `C:\Users\Montas\Documents\47flare\release-lab\g62-sdk-independent-20261109\venv`. Flask 2.2.5 e dependências vieram da wheelhouse local, com `--no-index`; a wheel do plugin foi instalada com `--no-index --no-deps`. `pip check`: sem dependências quebradas.

## Provas sintéticas

- Build determinista: dois builds, hashes iguais.
- Distribuição instalada/desativada: não cria rota nem importa o package; Core health responde 200.
- Ativação por spec host-owned: descoberta e factory funcionam; GET devolve resposta sintética, autorização backend é aplicada, POST sem CSRF recebe 400 e POST com token sintético válido recebe 200.
- Negação da autorização: GET recebe 403.
- Remoção física: `pip uninstall` apenas na venv descartável; novo processo confirma Core health 200, rota 404 e ausência do package em `sys.modules`.
- `pip check` após remoção: sem dependências quebradas.
- Os harnesses usam `Flask.test_client`; não abrem listeners nem contactam serviços. Pip foi restringido a `--no-index`; não foi usada rede para build/instalação.

Uma primeira execução do teste de ausência de import falhou porque a ordem alfabética executava primeiro os casos de ativação, que já tinham importado a distribuição. O caso de estado desativado foi ordenado primeiro; a repetição final passou. Isto foi uma correção do harness de prova, não do SDK nem do Core.

## Limitações identificadas

- A aprovação do plugin e ativação continuam host-owned através de configuração/código; não foram implementadas pelo plugin nem pelo Dashboard.
- O SDK explica a superfície mínima, mas a configuração do host e os passos do harness precisaram de ser adaptados manualmente a partir do exemplo. Um novo programador consegue seguir o padrão, mas ainda não existe um comando genérico de instalação/discovery.
- A prova valida carregamento no mesmo processo do Core; não demonstra sandbox, isolamento de sistema operativo, autenticidade do publicador, instalação operacional ou atualização/rollback.
- A ausência física foi demonstrada com desinstalação na venv sintética, não através de uma operação administrativa do Dashboard.

Não foi criada ou versionada wheel, venv ou cache. Artefactos descartáveis permanecem fora da worktree para revisão local.
