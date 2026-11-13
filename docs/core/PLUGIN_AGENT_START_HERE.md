# Plugins Core — começar aqui

Este guia permite iniciar um plugin independente contra o contrato Core v1.0, sem alterar o Core ou os outros plugins.

## Referências Git estáveis

- **Contrato normativo v1.0:** `feature/atlas-plugin-contract-v1`, commit `1d110fb47fc67bb8bc19a2bd4b46d3e18dd68e09` — [abrir no GitHub](https://github.com/47Flare/mission-control/tree/1d110fb47fc67bb8bc19a2bd4b46d3e18dd68e09).
- **SDK e exercício standalone:** `feature/atlas-plugin-standalone`, commit `8e464ff0d9d9ece0dce2c86c896c7f9f9f2aeee5` — [abrir no GitHub](https://github.com/47Flare/mission-control/tree/8e464ff0d9d9ece0dce2c86c896c7f9f9f2aeee5). A branch pode avançar com este guia; o commit acima identifica a versão validada original.

Não usar a branch `feature/atlas-core2-consolidation` como base: é uma linha divergente e não faz parte desta preparação.

## Documentação e exemplos

- Contrato: [`PLUGIN_CONTRACT_V1.md`](PLUGIN_CONTRACT_V1.md)
- APIs e build: [`PLUGIN_SDK_V1.md`](PLUGIN_SDK_V1.md), [`sdk/README.md`](../../sdk/README.md)
- Permissões e isolamento: [`PLUGIN_PERMISSIONS_ISOLATION_V1.md`](PLUGIN_PERMISSIONS_ISOLATION_V1.md)
- Pacotes e serviços: [`PLUGIN_PACKAGES_SERVICES_V1.md`](PLUGIN_PACKAGES_SERVICES_V1.md)
- Migração de módulos BO: [`PLUGIN_MIGRATION_GUIDE_V1.md`](PLUGIN_MIGRATION_GUIDE_V1.md)
- Instalação, ciclo de vida e testes: [`PLUGIN_INSTALL_UNINSTALL_V1.md`](PLUGIN_INSTALL_UNINSTALL_V1.md)
- Referência sem permissões próprias: [`sdk/examples/47flare_core2_reference_plugin/`](../../sdk/examples/47flare_core2_reference_plugin/)
- Exemplo com permissões próprias, GET/POST e CSRF: [`sdk/examples/47flare_example_plugin/`](../../sdk/examples/47flare_example_plugin/)
- Prova independente do Core: [`sdk/independent_demo/`](../../sdk/independent_demo/)
- Exercício real de instalação/ativação/remoção no standalone DEV: [`releases/atlas-reference-plugin-standalone.md`](releases/atlas-reference-plugin-standalone.md)

## Criar a worktree do plugin

Partir do standalone validado, que contém o código SDK usado no DEV. Criar branch e worktree próprias; substituir `ticker` por `maily`, `filer` ou `sql-eler` conforme o módulo:

```powershell
Set-Location C:\Users\Montas\Documents\47flare\panel
git fetch origin
git worktree add -b feature/ticker-plugin ..\worktrees\ticker-plugin origin/feature/atlas-plugin-standalone
Set-Location ..\worktrees\ticker-plugin
```

Se a branch já existir, não a recriar nem a mover: abrir a worktree atribuída ao agente e confirmar `git status` e `git branch --show-current`. Não editar a branch de contrato ou a worktree de outro agente.

## Manifesto, rotas e navegação

Cada distribuição tem `pyproject.toml`, package Python e `manifest.json`; declare um único entry point `47flare.core.plugins`. Mantenha `name` estável e namespaced, versão SemVer e intervalo `api_min`/`api_max` compatível com Core API `1.1.0`. Declare apenas o necessário:

- `features`: funcionalidades oferecidas; não são permissões.
- `permissions`: capacidades do plugin, por exemplo `ticker:view` e `ticker:manage`. Pode ser lista vazia.
- `services`: IDs declarativos; não criam catálogo nem provisionam recursos.
- `navigation`: chave estável, caminho e labels PT/EN; a entrada correspondente é registada no plugin.
- `configuration` e `configuration_schema`: chaves tipadas que o Core converte num formulário genérico por plugin. O plugin lê a sua configuração através de `context.settings`; os segredos usam `get_secret`. Guia: [PLUGIN_CONFIGURATION_V1.md](PLUGIN_CONFIGURATION_V1.md).
- `email_integrations`, `email_templates`, `events` e `ai_actions`: metadata declarativa, sujeita aos limites abaixo.
- `assistant_actions`: contrato experimental tipado; ver [PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md](PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md).

Implemente `create_plugin()` e `register(context)`, `initialize(context)`, `shutdown(context)`. Registe blueprints com `context.add_blueprint(...)`; cada endpoint/método tem de ter política explícita. Exemplo:

```python
context.add_blueprint(blueprint, policies={
    "index": {"GET": "ticker:view"},
    "update": {"POST": "ticker:manage"},
})
context.add_menu_item({
    "key": "ticker.home",
    "label": {"pt": "Ticker", "en": "Ticker"},
    "endpoint": "ticker.index",
    "permission": "ticker:view",
})
```

Políticas podem usar `core:authenticated` apenas para operações apropriadas a qualquer membro autenticado da conta; não usar para escrita privilegiada. A autorização é reavaliada no backend em cada pedido. O Core fornece identidade e contexto de conta; o plugin valida a propriedade do seu recurso nesse contexto. Métodos mutáveis exigem CSRF do Core, mesmo quando a autorização permite a operação. A navegação não é controlo de acesso.

Não crie login, sessão, autorização, auditoria ou acesso a dados de outro plugin. Portas só podem ser usadas se o host as injetar explicitamente para o plugin e aprovar a respetiva chave.

## Construir e testar uma wheel

O builder `sdk/build_example.ps1` constrói **o exemplo**, não um package arbitrário. Para o seu package, reproduza o mesmo build offline, com as versões exatas em `sdk/requirements-build.txt` (`setuptools==84.2.1`, `wheel==0.48.0`) já instaladas no Python de build. Execute na pasta que contém o `pyproject.toml`, mantendo a wheel fora do Git:

```powershell
$wheelOut = Join-Path $env:TEMP 'ticker-wheel'
New-Item -ItemType Directory -Force $wheelOut | Out-Null
$env:SOURCE_DATE_EPOCH = '1704067200'
python -c "import importlib.metadata as m; assert m.version('setuptools') == '84.2.1'; assert m.version('wheel') == '0.48.0'"
python -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir $wheelOut .
Get-FileHash -Algorithm SHA256 (Get-ChildItem $wheelOut -Filter '*.whl').FullName
```

Teste em venv descartável e com wheelhouse previamente aprovada; não use PyPI nem instale a wheel no Core operacional:

```powershell
python -m venv .venv-plugin-test
& .\.venv-plugin-test\Scripts\python.exe -m pip install --no-index --find-links C:\caminho\wheelhouse Flask==2.2.5 C:\caminho\ticker.whl
& .\.venv-plugin-test\Scripts\python.exe -m pip check
```

Crie um teste do package instalado usando `sdk/tests/test_installed_example_plugin.py` como modelo e o Core do checkout em `PYTHONPATH`. Teste manifest/entry point, estado instalado mas desativado, ativação explícita por `PluginSource`, rota permitida e negada, CSRF em POST, menu, incompatibilidade/ausência e Core health sem o plugin. Esse harness existente valida **o exemplo `example`**, não valida automaticamente o seu plugin. A instalação de uma wheel nunca a aprova ou ativa por si só.

## O que já existe e o que não prometer

Implementado no contrato/runtime v1: manifestos v1 e compatibilidade, fontes explicitamente aprovadas e import lazy, lifecycle básico, rotas protegidas por autorização Core, CSRF central, permissões opcionais, navegação PT/EN e injeção de portas `plugin_ports` aprovadas pelo host. O mecanismo standalone foi exercitado no CT 47000; a instalação da wheel e alteração do catálogo são operações privadas do host. Não existe instalação self-service pelo browser.

Ainda indisponível ou dependente de integração específica do host:

- `StoragePort` genérica para persistência isolada de plugins;
- serviço comum de email/templates utilizável pelos plugins;
- criação/provisionamento automático de serviços a partir do manifesto;
- executor de `ai_actions`;
- sandbox de processo: plugins executam no mesmo processo Python e têm de ser revistos e confiáveis.

`email_integrations`, `email_templates`, `events` e `ai_actions` são declarações, não prometem que existe um serviço operacional. O formulário e armazenamento genéricos de configuração estão implementados no standalone; `email_templates` e `events` ainda não têm renderer nem event bus comuns. `assistant_actions` é também metadata até o host aprovar a ação e fornecer execução/confirmador adequados; o broker Python atual é experimental. Não contornar uma lacuna lendo tabelas de outro plugin ou acedendo diretamente à SQLite do Core.

## Comunicar uma lacuna genérica ao Atlas

Antes de criar uma abstração no plugin, comunicar ao Atlas: branch e commit do plugin; referência do contrato usada; capacidade genérica em falta; menor reprodução/teste; fronteira de identidade/conta/segurança afetada; e API genérica proposta. Não incluir credenciais, dados de clientes ou segredos. Não alterar o contrato v1.0 nem implementar exceção específica no Core sem revisão. Até existir decisão, manter a integração opcional e falhar fechado quando a porta necessária não estiver disponível.
