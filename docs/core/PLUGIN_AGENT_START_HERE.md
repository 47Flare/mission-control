# Plugins Core — começar aqui

Este guia permite iniciar um plugin independente contra o Plugin Contract v1.0 / Core API 1.1.0 e as extensões aprovadas da referência Atlas atual, sem alterar o Core ou os outros plugins.

## Compatibilidade futura Android/iOS

O Atlas terá aplicações oficiais Android e iOS que reutilizam o mesmo Core, serviços e plugins do Atlas Web. A tecnologia para reutilizar a interface (Capacitor ou equivalente) será decidida futuramente. Não desenvolver aplicações móveis, APIs de push ou autenticação nativa nesta fase.

Ao desenvolver ou migrar um plugin:

- Mantém a lógica de negócio separada de templates, JavaScript e componentes Web.
- Usa identidade, contexto de conta, autenticação, autorização e auditoria fornecidos pelo Core. Revalida autorização e propriedade do recurso no backend em cada operação.
- Expõe operações por contratos, serviços ou endpoints autorizados reutilizáveis; não implementes uma operação que só possa ser acionada por uma página Web específica.
- Respeita sempre utilizador, conta selecionada, associação, permissões, pacote, serviço e recurso que o Core resolveu.
- Se oferecer interface, usa componentes responsivos e acessíveis por toque; evita dependências de APIs exclusivas do browser quando não forem necessárias.
- Executa operações demoradas por mecanismos cuja vida útil não dependa de manter a página aberta; comunica estado e resultado através de contratos do Core.
- Usa eventos autorizados e as políticas do [Notification Dispatcher v1.0](NOTIFICATION_DISPATCHER_V1.md) para notificações. A extensão está publicada no standalone DEV (`atlas-notification-dispatcher-00eeb25`). Um plugin só gera notificações ao declarar `notification_events` válidos e aprovados pelo host. Push, registo de dispositivos e som da marca continuam futuros.
- Mantém autenticação e autorização no Core e evita escolhas que impeçam no futuro um segundo fator móvel com credenciais criptográficas protegidas pelo dispositivo e biometria. Não acrescentes agora autenticação móvel, passkeys ou APIs nativas.
- Documenta APIs de browser necessárias, limitações em ecrãs pequenos, tarefas longas e outras limitações relevantes para clientes móveis.

Esta diretriz orienta apenas desenvolvimento novo; não pede reescrita preventiva dos plugins atuais.

## Referências Git estáveis

- **Contrato normativo v1.0:** `feature/atlas-plugin-contract-v1`, commit `1d110fb47fc67bb8bc19a2bd4b46d3e18dd68e09` — [abrir no GitHub](https://github.com/47Flare/mission-control/tree/1d110fb47fc67bb8bc19a2bd4b46d3e18dd68e09).
- **SDK e exercício standalone:** `feature/atlas-plugin-standalone`, commit `8e464ff0d9d9ece0dce2c86c896c7f9f9f2aeee5` — [abrir no GitHub](https://github.com/47Flare/mission-control/tree/8e464ff0d9d9ece0dce2c86c896c7f9f9f2aeee5). A branch pode avançar com este guia; o commit acima identifica a versão validada original.
- **Base atual para novos plugins (verificada em 2026-12-09):** `integration/patricia-core-dev-release` em `e709a518679ce59ce8435266862d13b469a15a15`, correspondente à release Atlas DEV `atlas-patricia-associations-e709a51`. Confirma a release e o HEAD remoto com [`docs/DEVELOPMENT_HOME.md`](../DEVELOPMENT_HOME.md) antes de começar.
- `feature/atlas-resource-registry` e `798cde5ac570fa18068ac8e3c062d76d79a4c7ad` continuam a documentar uma release histórica do Registry; esse branch está 270 commits atrás da base DEV verificada e não deve ser usado como base atual.

Antes de começar, regista as versões do Plugin Contract, Core API e extensões que o plugin utilizará. Usa `origin/integration/patricia-core-dev-release` no SHA verificado em `DEVELOPMENT_HOME.md`. Não bases um plugin em branches candidatas que estejam à frente da release operacional nem em branches históricos só por serem citados em exemplos antigos.

## Documentação e exemplos

- Fluxo Core → plugin → conta → recurso → ação: [`PLUGIN_INTEGRATION_FLOW.md`](PLUGIN_INTEGRATION_FLOW.md).
- Contrato: [`PLUGIN_CONTRACT_V1.md`](PLUGIN_CONTRACT_V1.md)
- APIs e build: [`PLUGIN_SDK_V1.md`](PLUGIN_SDK_V1.md), [`sdk/README.md`](../../sdk/README.md)
- Auditoria e eventos técnicos: [`PLUGIN_AUDIT_LOG_CONTRACT_V1.md`](PLUGIN_AUDIT_LOG_CONTRACT_V1.md) — `context.services.audit`, allowlists, correlação e consulta Superadmin.
- Permissões e isolamento: [`PLUGIN_PERMISSIONS_ISOLATION_V1.md`](PLUGIN_PERMISSIONS_ISOLATION_V1.md)
- Pacotes e serviços: [`PLUGIN_PACKAGES_SERVICES_V1.md`](PLUGIN_PACKAGES_SERVICES_V1.md)
- Migração de módulos BO: [`PLUGIN_MIGRATION_GUIDE_V1.md`](PLUGIN_MIGRATION_GUIDE_V1.md)
- Instalação, ciclo de vida e testes: [`PLUGIN_INSTALL_UNINSTALL_V1.md`](PLUGIN_INSTALL_UNINSTALL_V1.md)
- Infraestrutura operacional partilhada (estado e limites): [`PLUGIN_HOST_INFRASTRUCTURE_V1.md`](PLUGIN_HOST_INFRASTRUCTURE_V1.md). O Core API/worker da release DEV contêm as APIs descritas; disponibilidade para um plugin continua dependente da allowlist host-owned.
- Eventos notificáveis, destinatários, preferências, worker e email: [`NOTIFICATION_DISPATCHER_V1.md`](NOTIFICATION_DISPATCHER_V1.md). A publicação está registada; cada plugin continua a precisar de política `notification_events` aprovada e email está desligado por omissão.
- Capacidades genéricas de armazenamento, contexto Superadmin e resolução de serviço: [`PLUGIN_HOST_CAPABILITIES_V1.md`](PLUGIN_HOST_CAPABILITIES_V1.md). O código está na base DEV atual, mas cada `port_key` tem de ser aprovado no catálogo privado antes de ser injetado.
- Referência sem permissões próprias: [`sdk/examples/47flare_core2_reference_plugin/`](../../sdk/examples/47flare_core2_reference_plugin/)
- Exemplo com permissões próprias, GET/POST e CSRF: [`sdk/examples/47flare_example_plugin/`](../../sdk/examples/47flare_example_plugin/)
- Prova independente do Core: [`sdk/independent_demo/`](../../sdk/independent_demo/)
- Exercício real de instalação/ativação/remoção no standalone DEV: [`releases/atlas-reference-plugin-standalone.md`](releases/atlas-reference-plugin-standalone.md)

## Criar a worktree do plugin

Partir da base DEV atual indicada em `DEVELOPMENT_HOME.md`. Criar branch e worktree próprias; substituir `ticker` pelo plugin/tarefa:

```powershell
Set-Location C:\Users\Montas\Documents\47flare\panel
git fetch --no-tags origin
$task = 'security-watcher'
git worktree add -b "codex/$task" "..\worktrees\$task" origin/integration/patricia-core-dev-release
Set-Location "..\worktrees\$task"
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
- `resource_registry` versão 1: extensão implementada e publicada no Core DEV; declara tipos e relações fornecidos pelo plugin. Não concede acesso de leitura; os scopes consumidores são aprovados pelo host. Guia e API: [PLUGIN_RESOURCE_DISCOVERY.md](PLUGIN_RESOURCE_DISCOVERY.md).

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

Para descobrir recursos de outro plugin, use apenas `context.resources` e os tipos/relações que o host aprovou para esta distribuição. Não abra SQLite alheia nem importe módulos de outro plugin. As consultas derivam o contexto da conta da sessão Core e revalidam permissões; a descoberta não substitui a validação de propriedade e limites no plugin executor.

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

Para integrar uma aplicação Web externa através de um gateway, consulta [`APPLICATION_GATEWAY_AUTHORIZATION_V1.md`](APPLICATION_GATEWAY_AUTHORIZATION_V1.md), [`APPLICATION_GATEWAY_DEV_OPERATIONS.md`](APPLICATION_GATEWAY_DEV_OPERATIONS.md) e [`APPLICATION_GATEWAY_LAB_DEMO.md`](APPLICATION_GATEWAY_LAB_DEMO.md). A extensão `application-gateway-authorization/1.1.0` está operacional no Atlas DEV com upstream sintético. Para SQL Manager/phpMyAdmin, seguir também [`APPLICATION_GATEWAY_SQL_SIGNON_V1_1.md`](APPLICATION_GATEWAY_SQL_SIGNON_V1_1.md): target/service/permission/resource usam IDs exatos declarados, o Core revalida cada pedido, e recibos só passam server-to-server por mTLS. O protocolo host-side está publicado, mas a política DEV não configura broker nem target SQL; phpMyAdmin não está integrado. Cada aplicação real exige política host-owned, upstream isolado por ACL/mTLS e validação de isolamento antes de ser apontada pelo Gateway.

Implementado na referência Core DEV (Plugin Contract v1.0 / Core API 1.1.0): manifestos v1 e compatibilidade, fontes explicitamente aprovadas e import lazy, lifecycle básico, rotas protegidas por autorização Core, CSRF central, permissões, navegação PT/EN, configurações declarativas, Resource Registry v1 e worker separado. `core.plugin_storage`, `core.account_context`, `core.account_directory`, `core.service_entitlements`, `context.resources.own_services(...)`, `resolve_service_id(service_key, ...)` e `navigation.roles` estão implementados na base DEV. A presença de uma API não concede acesso: o catálogo privado do host tem de allowlistar cada `port_key`, capability e configuração para a distribuição concreta. A distribuição/instalação e alteração do catálogo continuam operações privadas do host; não existe instalação self-service pelo browser.

Ainda indisponível ou dependente de integração específica do host:

- A disponibilidade operacional de cada `port_key`, incluindo `core.plugin_storage`, `core.account_context`, `core.account_directory`, `core.service_entitlements` e `core.dns_resolver`, depende da allowlist da distribuição no catálogo privado do host; a presença de uma porta no Core não a concede a todos os plugins.
- serviço comum de email/templates utilizável pelos plugins;
- criação/provisionamento automático de serviços a partir do manifesto;
- executor de produção para `assistant_actions` (a superfície tipada atual é experimental);
- sandbox de processo: plugins executam no mesmo processo Python e têm de ser revistos e confiáveis.

`email_integrations`, `email_templates` e `ai_actions` continuam declarações; `email_templates` ainda não tem renderer comum. `events` só origina notificações quando também está declarada uma política `notification_events` aprovada. O Notification Dispatcher v1 está publicado no standalone DEV como `atlas-notification-dispatcher-00eeb25`; email continua desligado por omissão. `assistant_actions` dispõe de superfície tipada experimental, sem API REST, confirmação persistente nem integração da pesquisa/Kiki. Não contornar lacunas lendo tabelas de outro plugin ou acedendo diretamente à SQLite do Core.

## Comunicar uma lacuna genérica ao Atlas

Antes de criar uma abstração no plugin, comunicar ao Atlas: branch e commit do plugin; referência do contrato usada; capacidade genérica em falta; menor reprodução/teste; fronteira de identidade/conta/segurança afetada; e API genérica proposta. Não incluir credenciais, dados de clientes ou segredos. Não alterar o contrato v1.0 nem implementar exceção específica no Core sem revisão. Até existir decisão, manter a integração opcional e falhar fechado quando a porta necessária não estiver disponível.
