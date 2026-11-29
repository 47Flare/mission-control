# SDK mínimo de plugins 47Flare — v1

Para o fluxo ponta a ponta e os estados de implementação, consulta [`PLUGIN_INTEGRATION_FLOW.md`](PLUGIN_INTEGRATION_FLOW.md).

O contrato de emissão de auditoria e eventos técnicos através de `context.services.audit`, incluindo os campos e reason-codes aceites, está em [`PLUGIN_AUDIT_LOG_CONTRACT_V1.md`](PLUGIN_AUDIT_LOG_CONTRACT_V1.md). Está implementado e publicado no DEV desde `atlas-mc-logs-02-a4c7ea7`; não requer capability adicional no manifesto. A emissão é opcional para cada plugin.

Extensões genéricas para armazenamento isolado, contexto Superadmin, diretório de contas, resolução de serviços declarativos e navegação por papel estão documentadas em [`PLUGIN_HOST_CAPABILITIES_V1.md`](PLUGIN_HOST_CAPABILITIES_V1.md). A extensão base está em `feature/atlas-generic-plugin-host-capabilities` (59f77b6); as adições administrativas estão nesta branch Atlas e só ficam disponíveis no DEV após a sua publicação e allowlist do host.

Estado desta referência: **Plugin Contract v1.0 / Core API `1.1.0` disponível no standalone DEV**, incluindo manifesto, rotas, políticas, CSRF, loader verificado, lifecycle, configurações declarativas e Resource Registry v1. A prova de ciclo de vida do plugin de referência está em `releases/atlas-reference-plugin-standalone.md`; a publicação do Registry está em `releases/atlas-resource-registry-798cde5.md`. Wheels e catálogo são geridos pelo host. Não há descoberta automática, hot-unload, sandbox de processo ou instalação pelo processo Web. O Registry é uma API Python in-process, não uma API REST.

Consulte `PLUGIN_DOCUMENTATION_INDEX.md` para a matriz completa do que está implementado ou apenas especificado e `PLUGIN_MIGRATION_GUIDE_V1.md` para adaptação de módulos BO.

## Capacidades host-approved adicionais

### Preferências globais do utilizador

Quando o host compõe `CoreServices.user_preferences`, cada `PluginContext` recebe
`context.preferences`, uma vista request-bound. `context.preferences.current()`
devolve `{language_preference, language, theme}` para a identidade autenticada
actual. A vista não aceita subject nem account ID, pelo que um plugin não pode
consultar preferências de terceiros. Para interfaces Web, o script Core
`/dashboard/preferences.js` publica `window.AtlasPreferences.current()`,
`subscribe(handler)` e `set({language?, theme?})`; a gravação usa a API Core
autenticada e o token CSRF da sessão. O armazenamento é por identidade, não por
conta ou dispositivo. Antes da resposta Core, o browser usa a língua e o tema
do dispositivo e não reutiliza cache local entre identidades. Consulte
[`USER_PREFERENCES_V1.md`](USER_PREFERENCES_V1.md).

Os valores são `language_preference=auto|pt-PT|en`, idioma efectivo `pt-PT|en`
e `theme=system|light|dark`. `auto` resolve o `Accept-Language` da sessão actual
e usa PT-PT quando nenhuma língua suportada é indicada. `system` segue a
preferência de cor do dispositivo.

### Notificações centrais

Quando o Core fornece `core.events`, o `PluginContext` expõe também
`context.notifications.publish(event_type, *, idempotency_key, payload)`.
O plugin só pode publicar um `notification_events` declarado no manifesto; o
SDK vincula a permissão à declaração e não aceita destinatário, utilizador,
conta, URL ou template arbitrário no payload. O Core obtém a conta da sessão e
revalida a autorização. Em tarefa periódica, use
`publish_from_worker(event_type, account_id=..., service_id=...,
idempotency_key=..., payload=...)`; o worker valida a associação ativa do
serviço e a composição aplicada.

O retorno é o ID do evento aceite na outbox, não uma confirmação de envio ou
entrega. O Core resolve destinatários, idioma, consentimento, template e
transporte; o plugin não envia SMTP. `notification_events` declara assunto
PT/EN, campos e tipos allowlisted, canais, serviço e permissão. Campos em
`required_body_fields` têm de estar presentes; HTML fornecido pelo plugin
nunca é interpretado. Consulte
[`NOTIFICATION_DISPATCHER_V1.md`](NOTIFICATION_DISPATCHER_V1.md) para estados,
preferências, retries e auditoria.

O `PluginSource.port_keys` é a autorização do host para capacidades fora do manifesto. O host injeta `core.plugin_storage`, `core.account_context` e `core.account_directory` apenas às fontes que os declarem na respetiva allowlist. O PluginManager vincula automaticamente o provider de storage ao ID da fonte; o plugin recebe a sua store isolada, nunca o provider global.

O Resource Registry fornece `context.resources.own_services(...)` e `resolve_service_id(service_key, ...)`, que lista/resolvê a associação ativa declarada do próprio provider, na conta autorizada. Para uma operação Superadmin, primeiro obtenha `ClientContext` através de `core.account_context`; nunca construa o contexto a partir de dados do browser. Exemplos completos, limitações e testes sintéticos: [`PLUGIN_HOST_CAPABILITIES_V1.md`](PLUGIN_HOST_CAPABILITIES_V1.md).

### Direção de compatibilidade móvel

Plugins Atlas devem manter lógica de domínio independente da interface Web e expor operações por contratos autorizados do Core, respeitando identidade e contexto da conta. Interfaces devem ser responsivas e tarefas demoradas não podem depender de uma página aberta. Android/iOS, Capacitor, APIs nativas, push e autenticação móvel são decisões futuras; não fazem parte do SDK atual. Consulte `PLUGIN_AGENT_START_HERE.md` e a secção “Compatibilidade futura com Android e iOS” em `CORE2-ARCHITECTURE.md`.

## Estrutura mínima

O exemplo executável está em `sdk/examples/47flare_example_plugin/`:

```text
pyproject.toml
flare_example_plugin/
  __init__.py
  manifest.json
```

O `pyproject.toml` declara a distribuição, versão, Python mínimo, dependências e exatamente um entry point `47flare.core.plugins`. O manifesto repete a identidade/versão e declara a janela Core. Dependências Python (`project.dependencies`) não são dependências entre plugins (`manifest.dependencies`).

Uma factory pública `create_plugin()` devolve uma implementação com `register(context)`, `initialize(context)` e `shutdown(context)`. Em `register`, usar somente `PluginContext`: políticas por endpoint/método e menu PT/EN. O host aplica autorização e CSRF; autorização permitida não dispensa CSRF. Não importar `auth.py`, não criar registry próprio e não aceder diretamente a serviços operacionais.

## Construção

Com Python compatível e os requisitos de build disponíveis localmente:

```powershell
Set-Location C:\path\to\47flare-checkout
& .\sdk\build_example.ps1 `
  -PythonPath C:\path\to\python.exe `
  -WheelOutputDirectory C:\path\to\external\example-wheel
```

Substitua os caminhos de exemplo por caminhos existentes no seu ambiente. O checkout indicado deve conter o diretório `sdk/`; a saída da wheel deve ficar fora do checkout.

O script exige as versões exatas em `sdk/requirements-build.txt` já presentes no interpretador indicado, fixa `SOURCE_DATE_EPOCH`, aponta `TEMP/TMP` para a saída autorizada e chama pip com `--no-index`; não instala dependências nem contacta PyPI. Com o mesmo source, Python e build lock, o resultado esperado é uma wheel determinista `47flare_example_plugin-1.0.0-py3-none-any.whl` com SHA-256 impresso. Guarde a wheel fora da worktree; não a versione.

## Instalação e validação

Instalar apenas em venv descartável, com Flask vindo de uma wheelhouse aprovada:

```powershell
python -m venv .venv-example
.\.venv-example\Scripts\python.exe -m pip install --no-index --find-links C:\path\to\approved-wheelhouse Flask==2.2.5
.\.venv-example\Scripts\python.exe -m pip install --no-index --no-deps dist\47flare_example_plugin-1.0.0-py3-none-any.whl
.\.venv-example\Scripts\python.exe -m pip check
```

A instalação de uma wheel não a torna automaticamente confiável ou ativada. O host tem de aprovar a identidade e composição. O Core aceita uma extensão declarativa host-owned ao catálogo estático através de `PluginDistributionSpec`; esta extensão continua a usar o resolver, validador e importer verificados existentes. Não varre entry points arbitrários e a instalação nunca aprova a própria distribuição.

Exemplo de aprovação e ativação explícitas:

```python
from core.dashboard import create_modular_dashboard_app
from core.plugin_sources import PluginDistributionSpec

example = PluginDistributionSpec(
    name="example",
    distribution_name="47flare-example-plugin",
    entry_point_name="example",
    entry_point_value="flare_example_plugin:create_plugin",
    module_name="flare_example_plugin",
    manifest_path="flare_example_plugin/manifest.json",
)
app = create_modular_dashboard_app(
    secret_key=host_session_key,
    services=host_services,
    additional_plugin_specs=(example,),
    enabled_plugins={"example"},
)
```

`host_session_key` e `host_services` são fornecidos pelo composition root confiável. O plugin não escolhe `enabled_plugins`; o administrador/host controla esse estado. A composição sem o spec deixa o plugin ausente, e a composição com o spec mas sem o ID em `enabled_plugins` deixa-o instalado e desativado.

Depois de instalar a wheel e de ter a checkout Core na raiz de importação, executar no interpretador da venv:

```powershell
python sdk/tests/test_installed_example_plugin.py
python -m pip uninstall -y 47flare-example-plugin
python sdk/tests/test_example_core_absent.py
```

O primeiro harness verifica o package instalado pelo resolver normal, aplicação Core, factory, menu, autorização, CSRF, estado desativado e incompatibilidade. O segundo é executado depois da remoção física e verifica que o Core continua saudável sem imports/rotas do exemplo.

O plugin `core2-reference` demonstra a API sem permissões próprias e foi instalado operacionalmente no standalone DEV pelo catálogo privado do host; o resultado e os limites estão em `docs/core/releases/atlas-reference-plugin-standalone.md`. O exemplo `47flare_example_plugin` continua destinado ao harness independente. A aprovação é sempre declarada pelo host; não existe descoberta automática ou instalação de packages através do Dashboard.

## Segurança e lifecycle

- Python plugin corre no mesmo processo do Core. Não há isolamento contra código malicioso.
- RECORD detecta divergência local face aos hashes registados; não autentica publicador nem artefacto.
- Só instalar wheels adquiridas e revistas por canal aprovado; fixar hash no lock.
- A desativação é aplicada numa nova composição antes do arranque. Depois do registo de blueprints não há hot-disable seguro; reiniciar/criar uma aplicação nova sem o plugin.
- O Core não instala packages por upload nem executa resolver de dependências na aplicação.
- A prova de autor independente da G62 está em `sdk/independent_demo/`: demonstra package, manifesto, factory, permissões, rota, instalação offline numa venv descartável, composição explícita pelo host, CSRF e ausência física. O relatório de origem regista exatamente os materiais públicos utilizados; a prova continua laboratorial e não autentica o publicador.
- A página `/dashboard/admin/plugins` e o store SQLite G61 são **operacionais no standalone DEV** e também testados em laboratório. A fábrica standalone lê apenas o catálogo privado `instance/plugins.json`; a aplicação não instala packages. O store é dedicado `plugin-state.sqlite`, distinto da base de clientes.
- Só uma identidade autenticada com papel `superadmin` e autorização Core positiva `admin:plugins` pode consultar ou alterar o estado. Todos os POST validam o token CSRF do host. Cliente, delegado, ausência de identidade, autorização recusada e token inválido são recusados no backend.
- O catálogo administrável vem apenas de IDs confiáveis do host e de fontes aprovadas; cada linha distingue instalação, compatibilidade, dependências, estado atual, estado desejado, estado aplicado e alteração pendente. Uma distribuição ausente ou incompatível não pode ser ativada por esta interface. Nenhum pedido HTTP instala, atualiza, remove ou executa wheels/código.
- Uma alteração valida revisão concorrente, chave de idempotência, dependências e ator; persiste o estado desejado e um evento durável. A identidade do administrador é guardada como pseudónimo HMAC, não como subject em claro; erros são códigos sanitizados. A operação fica pendente até uma composição nova verificar o snapshot e o confirmar por compare-and-set. Uma composição obsoleta falha fechada e não é devolvida como utilizável.
- A composição em curso nunca é alterada. Não há hot-unload. A ativação/desativação só entra em vigor numa composição nova, publicada por reinício controlado do standalone. A instalação/atualização/remoção dos arquivos permanece uma operação de host, separada do Dashboard.
- A instalação, ativação, desativação, remoção e reinstalação da referência foram exercitadas no standalone DEV; registo de backup e provas HTTP constam em `releases/atlas-reference-plugin-standalone.md`.

## Exemplo

`/example` devolve `{"plugin":"example","status":"ok"}` e exige `example:view`; não expõe dados de identidade. `POST /example/action` exige `example:manage` e o guard CSRF central. A rota aparece no menu só porque o manager publicou a entrada; o menu nunca é controlo de autorização.

## Ações invocáveis por assistentes (experimental)

O campo histórico `ai_actions` continua a ser uma lista de identificadores descritivos. Para o novo contrato tipado opcional, consulte [Ações para assistentes — contrato experimental](PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md). Um manifesto v1 sem `assistant_actions` mantém compatibilidade integral.

Uma ação declara schema de parâmetros estrito, capability, scope, resource type, risco, efeito, confirmação e resultado esperado PT/EN. A capability tem de existir em `permissions`; declarar uma ação não a concede. O host aprova IDs de ações em `PluginSource.approved_assistant_actions`. O plugin regista o handler através de `context.register_assistant_action(...)`; ações não aprovadas não aparecem. O Core/broker revalida identidade, conta, autorização e recurso em cada execução.

Este contrato ainda é experimental: não há endpoint REST, confirmação persistente, ledger idempotente, integração operacional de pacote/serviço nem handoff da pesquisa. O store em memória só serve a testes. Não adicionar IA ou chamada externa ao Core e não assumir que a declaração torna a ação operacional.

## Configuração declarativa administrada pelo Core

O contrato de configuração tipada está disponível no Core API 1.1 e mantém compatibilidade com manifestos v1 antigos. Consulte [PLUGIN_CONFIGURATION_V1.md](PLUGIN_CONFIGURATION_V1.md) para schema, limites, segurança e testes. O plugin declara `configuration_schema` e mantém os identificadores em `configuration`. O Core gera `/dashboard/admin/plugins/<plugin_id>/settings`, protegido por autenticação Superadmin, autorização `admin:plugins` e CSRF; só está disponível enquanto a fonte do plugin está ativa.

O plugin recebe uma vista imutável, limitada ao próprio ID e ao schema ativo: `context.settings.get(key)` lê valores normais e `context.settings.get_secret(key)` lê campos `secret: true`. A página Core administra os valores; o plugin não recebe método de escrita. Os segredos não admitem defaults, não são renderizados de volta, e ficam cifrados por AES-GCM em `plugin-config.sqlite3`, com chave separada `plugin-config.key` na raiz privada da instância. O plugin valida regras próprias e testa ligações através das suas operações protegidas.

O formulário e a leitura isolada estão implementados no standalone DEV e cobertos pelo fixture sintético em `tests/test_plugin_configuration.py`. `email_templates` continua metadata e não é um mecanismo de renderização. O dispatcher de notificações é uma extensão aditiva documentada em [NOTIFICATION_DISPATCHER_V1.md](NOTIFICATION_DISPATCHER_V1.md), publicada como `atlas-notification-dispatcher-00eeb25`; apenas eventos com política `notification_events` usam o renderer Core genérico e seguro. Eventos apenas declarados em `events` não criam notificações. Email mantém-se desligado por omissão.

## Resource Registry v1 — extensão aditiva

O manifesto pode declarar `resource_registry: {version: 1, types: [...], relations: [...]}`. O plugin regista os seus recursos com `context.resources.register(...)` e consulta dados apenas através de `discover`, `get`, `related` e `discover_services`. Consulte [PLUGIN_RESOURCE_DISCOVERY.md](PLUGIN_RESOURCE_DISCOVERY.md) para schemas, ownership, allowlists do host e exemplos.

As leituras também aceitam `context=` para uma conta explicitamente selecionada por Superadmin, desde que a distribuição esteja aprovada para `core.account_context` e os scopes de recurso estejam aprovados pelo host. O mesmo contexto devolvido pelo Core é revalidado em cada leitura e pode ser passado a `core.service_entitlements.limits_for_service(..., context=...)`. Esta extensão aditiva preserva as chamadas de clientes sem argumento `context`; ver [PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md](PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md) para a versão, política, exemplos e limites.

Esta extensão não altera o significado do contrato de manifesto v1.0 nem o Core API `1.1.0`: campos ausentes continuam válidos. O host injeta a vista somente a fontes aprovadas e configura scopes de leitura explicitamente em `PluginSource.resource_read_types`/`resource_read_relations` ou no catálogo privado de distribuição. Declaração de tipo não é aprovação de leitura.

O Resource Registry usa uma SQLite privada separada para referências e metadados allowlisted; a SQLite administrativa existente continua a ser fonte de verdade para contas, serviços associados e servidores Core. O plugin não recebe conexão SQLite. As operações Python in-process estão implementadas e publicadas no standalone DEV `atlas-resource-registry-798cde5`, com testes sintéticos. Ainda não foram adotadas por plugins especializados. Não há endpoints REST ou API para processos remotos nesta extensão.
