# 47Flare Core Plugin Contract v1.0

**Versão deste contrato:** `1.0`. **Core API compatível nesta implementação:** `1.1.0` (major 1). Este contrato é genérico e aplica-se a qualquer plugin aprovado pelo host. Os exemplos não criam exceções por produto ou equipa. Em caso de divergência, prevalecem este contrato e as interfaces públicas em `core/contracts.py`, `core/plugins.py` e `core/plugin_registry.py`.

## 1. Fronteira e confiança

- Plugins executam no mesmo processo Python do Core. Não existe isolamento de processo, sandbox ou proteção contra código Python malicioso.
- O host mantém uma allowlist de plugins confiáveis e fornece `PluginSource` com loader/factory explícito. Não se varrem diretórios, não se executam entrypoints de metadados arbitrários e não se importa código apenas porque existe um pacote.
- A factory pública `create_core_app(...)` cria uma aplicação Flask nova, instala middleware Core, descobre metadados, ativa apenas IDs explicitamente autorizados e só devolve a app após composição concluída.
- `auth.py` continua legado. Este contrato não declara que o Dashboard atual já usa esta factory.

## 2. Manifesto

`PluginManifest` é o manifesto versionado único. O identificador é `name`, minúsculo, estável e único dentro do catálogo aprovado pelo host. O host mantém a reserva de IDs e as fontes aprovadas; um plugin não pode aprovar a própria distribuição.

```python
from core import CORE_API_VERSION
from core.contracts import PluginManifest

manifest = PluginManifest(
    name="sample-plugin",
    version="1.0.0",
    entrypoint="sample_plugin:create_plugin",
    api_min=CORE_API_VERSION,
    api_max=CORE_API_VERSION,
    dependencies=(),  # dependências obrigatórias de outros plugins
)
```

`version`, `api_min` e `api_max` usam `major.minor.patch`. O intervalo Core é inclusivo. `dependencies` é uma tupla de IDs canónicos, sem duplicados nem auto-dependência. Capacidades opcionais devem ser serviços Core opcionais, não dependências rígidas nem imports cruzados.

`entrypoint` é informativo e validado; não é executado pelo manager. A composição confiável associa o manifesto a uma factory Python concreta em `PluginSource`. A factory tem de ser lazy: nenhum import do plugin ocorre durante discovery.

O manifesto pode anunciar `features`, `permissions`, `services`, `navigation`, `configuration`, `email_integrations` e `ai_actions`. Todos estes campos podem estar vazios. `features` descreve produto, `permissions` descreve capabilities próprias e `services` identifica serviços oferecidos; nenhum destes campos, por si, concede grants, cria catálogo operacional, envia email ou executa ações. `navigation` declara entradas PT/EN e a permission opcional; o código tem de registar a entrada equivalente pelo `PluginContext`. No shell Core modular, entradas ativas e autorizadas são apresentadas no menu, pesquisa e cartões.

`notification_events` é uma extensão aditiva versionada no guia [Notification Dispatcher v1.0](NOTIFICATION_DISPATCHER_V1.md). A extensão exige também IDs declarados em `events`; por si só, a declaração não ativa o plugin, não concede grants, não envia email e não torna disponível um canal desligado. Confirma a versão instalada no Core DEV antes de a utilizar.

O campo opcional `resource_registry` é uma extensão aditiva versionada; não altera o contrato base v1.0. A versão 1 e a API `context.resources` estão especificadas e limitadas em [`PLUGIN_RESOURCE_DISCOVERY.md`](PLUGIN_RESOURCE_DISCOVERY.md). Declarar recursos não concede leitura: os scopes são aprovados separadamente pelo host.

As extensões aditivas de capacidades host-approved (storage isolado, contexto de conta Superadmin e resolução do serviço próprio) estão especificadas em [`PLUGIN_HOST_CAPABILITIES_V1.md`](PLUGIN_HOST_CAPABILITIES_V1.md). Não alteram o manifesto v1 nem estão presentes na release DEV `b4f8953`.

## 3. Interfaces públicas

As definições normativas estão em `core/contracts.py`:

- `Identity(subject_id, account_id, role, authenticated)` — identidade derivada da sessão autenticada pelo host.
- `ClientContext(owner_account_id, access_account_id, delegated)` e `HostingContext(hosting_id, owner_account_id)` — resolvidos no servidor; IDs enviados pelo browser não são autoridade.
- `AuthorizationRequest(identity, permission, client, hosting, resource_id)` e `AuthorizationDecision(allowed, reason, delegation_id)`.
- `CoreServices(identity, authorization, audit, secrets, delegation, client_context, hosting_context, plugin_ports, sessions)` — portas tipadas fornecidas pelo host. `secrets`, `delegation`, resolvers e `sessions` são opcionais conforme o uso; `sessions` fornece apenas `rotate_csrf()` e `invalidate()` e não autentica nem executa OAuth. `secrets` é separado da configuração normal. `plugin_ports` contém capacidades injetadas pelo composition root confiável, nunca valores do browser nem configuração/secrets. Cada `PluginSource` declara `port_keys`; o manager entrega somente os bundles autorizados ao plugin num mapa recursivamente imutável. Isto limita capacidades acidentais, mas não constitui sandbox contra código Python malicioso no mesmo processo.
- `SessionLifecycleService` — ciclo de sessão controlado pelo host. O host chama `rotate_csrf()` depois de login, logout, renovação ou mudança de privilégios, e `invalidate()` em logout/revogação. A implementação não decide identidade, expiração nem política de OAuth.
- `ClientContextResolver` e `HostingContextResolver` — funções do host que resolvem as associações no backend; nunca aceitam contexto autoritativo diretamente do browser.
- `AuditSink.emit(event, fields)` — eventos de auditoria estruturados e sanitizados; ver o contrato aditivo [Plugin Audit and Technical Events v1.0](PLUGIN_AUDIT_LOG_CONTRACT_V1.md).
- `CoreConfig.for_plugin(name)` — mapa namespaced para valores não secretos. Credenciais só podem vir de `CoreServices.secrets.get_secret(name)`.
- `PluginContext` — único ponto de registo permitido ao plugin.

Não criar uma segunda sessão, permission engine, delegação, auditoria ou registry dentro do plugin. O Core revalida autorização em cada pedido plugin. A política operacional específica continua a poder fazer verificações adicionais no ponto de uso. Portas funcionais específicas (por exemplo, catálogo de bases ou repositório de Email) podem ser entregues em `CoreServices.plugin_ports[plugin_id]`; a ausência de uma porta obrigatória deve falhar fechado, antes do registo de rotas ou de efeitos externos. O Core mantém-se agnóstico ao tipo concreto dessas portas.

## 4. Estrutura e lifecycle obrigatório

```python
from flask import Blueprint

class SamplePlugin:
    def register(self, context):
        bp = Blueprint("sample_plugin", __name__)
        bp.add_url_rule("/sample", "index", self.index, methods=["GET"])
        bp.add_url_rule("/sample", "save", self.save, methods=["POST"])
        context.add_blueprint(bp, permission="sample:view")
        context.add_permission("sample:manage")
        context.add_menu_item({
            "key": "sample-plugin.home",
            "label": {"pt": "Exemplo", "en": "Example"},
            "endpoint": "sample_plugin.index",
            "permission": "sample:view",
        })

    def initialize(self, context):
        # Apenas recursos locais explícitos, seguros e reversíveis.
        pass

    def shutdown(self, context):
        # Libertar os recursos adquiridos em initialize; no-op se não aplicável.
        pass

    def index(self):
        ...

    def save(self):
        ...

def create_plugin():
    return SamplePlugin()
```

O host constrói `PluginSource(manifest, create_plugin)` e chama `create_core_app(secret_key=..., services=..., sources=..., trusted_plugins={...}, enabled_plugins={...}, config=...)`. O `secret_key` vem da configuração segura do host, tem pelo menos 32 bytes e nunca vem do plugin, URL ou manifesto.

O composition root local usa `core.plugin_sources.core_plugin_sources()` para obter as quatro fontes estáticas. A função partilha o mesmo `lazy_module_factory` para todos os plugins e não importa os packages até ativação explícita. A allowlist é `TRUSTED_CORE_PLUGINS`; não se descobre código por varrimento de diretórios.

O exemplo completo com factory, services sintéticos, manifesto, blueprint, menu e formulário CSRF usa o manager real em `tests/core_contract/example_plugin.py`; `tests/test_core_contract_example.py` executa-o.

### Fase `register`

`register(context)` é síncrona e só prepara blueprints, permissões e navegação através de `PluginContext`. Não recebe `Flask`, não altera `app.extensions`, registry global, filesystem, schema, rede, serviços ou workers. O manager valida os dados staged antes de `initialize`.

- Cada rota tem política explícita: `permission="module:action"` define o valor-base ou `policies={"view": "module:view", "mutate": {"POST": "module:manage"}}` define por endpoint/método. Sem política aplicável, a composição falha. `HEAD` herda `GET`; `OPTIONS` herda `GET` ou a primeira política explícita do endpoint.
- O Core valida identidade, resolve contexto cliente e `hosting_id` server-side quando presente, e chama `AuthorizationService.authorize` em cada pedido de rota plugin. Autorização nunca substitui CSRF: o guard central valida primeiro todos os métodos mutáveis.
- Permissões usam `module:action`, por exemplo `email:view`, `email:manage`, `databases:view`, `files:view`, `tickets:manage`.
- Menu exige `key`, labels PT/EN e endpoint Flask namespaced. Se `permission` for definida, tem de estar registada; sem permissão própria, o shell requer `core:authenticated` para a apresentar. Menu é apresentação, nunca autorização.
- Não registar rotas por `app.route`, nem chamar `app.register_blueprint` diretamente.

## 5. CSRF obrigatório

O host protege centralmente todas as rotas dos blueprints registados pelo manager. Métodos seguros são apenas `GET`, `HEAD` e `OPTIONS`; qualquer outro método exige token, incluindo POST, PUT, PATCH e DELETE. Não há isenções ou bypasses de plugin na v1.

O guard CSRF do host executa antes dos hooks do blueprint, independentemente do resultado de autorização. Falta, token inválido ou sessão sem token é recusado com HTTP 400; autorização negada continua a ser recusada com HTTP 401/403 depois de CSRF válido. Um `before_request` do plugin não pode substituir nem short-circuitar o guard do host.

Templates podem renderizar `{{ core_csrf_token() }}`:

```html
<input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}">
```

Clientes JSON enviam `X-CSRF-Token`. Tokens são comparados em tempo constante e vinculados à sessão Flask assinada. O Core identity/session adapter deve chamar `app.extensions["47flare.csrf"].rotate()` em login, logout, elevação/redução de privilégios e renovação da sessão. Não aceitar token em query string. Webhooks sem sessão não pertencem ao registo de rotas plugin v1; exigem desenho/revisão próprios, sem isenção genérica.

## 6. Registo staged, atomicidade e falhas

O manager não afirma rollback universal de Flask. A estratégia é:

1. Validar manifesto, allowlist, compatibilidade e dependências antes do loader.
2. Chamar factory e `register`, recolhendo num staging local.
3. Validar nomes de blueprints/menu/permissões antes da montagem.
4. Registar blueprints na app Flask nova ainda não devolvida; validar endpoints, colisões URL/método e política explícita para cada método.
5. Executar `initialize` só após a composição de rotas validada. Inicializadores não aplicam migrations nem fazem efeitos externos irreversíveis.
6. Publicar menu/permissões e devolver a app depois da inicialização concluída.
7. Falhas de registo/política/inicialização chamam `shutdown` best-effort e abortam a factory. Flask não oferece rollback geral de blueprints; a app incompleta nunca é devolvida. Também não se promete rollback de efeitos externos arbitrários já iniciados.

Estados e diagnósticos estão em `PluginManager.states`/`diagnostics`: `discovered`, `disabled`, `untrusted`, `incompatible`, `missing`, `dependency_failed`, `failed`, `enabled`, `stopped`. Diagnósticos não guardam texto de exceção nem segredos.

Desativação é anterior à montagem: omitir o ID de `enabled_plugins` ou chamar `disable(name)` antes de ativar. Depois de rotas montadas, não existe hot-disable seguro; é necessário criar uma app nova sem o plugin. Desligar workers/transporte é responsabilidade do plugin e deve ser feito em `shutdown`.

## 7. Exemplo de autorização e configuração

`PluginContext` fornece `context.services.authorization`, `identity`, `audit`, `delegation`, `client_context` e `hosting_context`. Para uma chamada não HTTP, o plugin cria um `AuthorizationRequest` com identidade/contexto atual e exige `decision.allowed is True`; operações longas revalidam delegação imediatamente antes do efeito.

```python
decision = context.services.authorization.authorize(
    AuthorizationRequest(identity=identity, permission="sample:manage", client=client)
)
if decision.allowed is not True:
    raise PermissionError("operation denied")

mode = context.config.get("mode", "disabled")  # valor backend, não secreto
password = context.secrets.get_secret("sample.provider_password") if context.secrets else None
context.services.audit.emit("sample_operation", {"result": "denied"})
```

Não registar o valor secreto nem colocá-lo em menus, logs ou exceções.

## 8. Dependências, compatibilidade e teste

- Manager só carrega IDs confiáveis que estejam em `trusted_plugins` e explicitamente ativados.
- Dependências declaradas têm de existir e estar ativadas. Ciclos, incompatibilidade ou dependência falhada impedem apenas o plugin dependente; plugins independentes podem arrancar.
- SemVer do plugin e limites Core são validados antes de chamar loader. API atual: `1.1.0`; declarar uma janela que inclua `1.1.0`.
- Não adicionar import de plugin a `auth.py`. O host é o único composition root e mantém a lista de fontes e allowlist estáticas em código/configuração confiável.
- Testes de conformidade centrais: `python -m unittest tests.test_core_plugins -v`; depois de a branch central ser distribuída para a worktree, os agentes executam a suite e acrescentam o seu próprio `PluginSource` sintético para testar a factory real, import lazy, disable, init failure, rotas, autorização e CSRF.
- Exemplo executável e verificação do formulário: `python -m unittest tests.test_core_contract_example -v`.
- Suite consolidada: `dev/test.ps1`, apenas com fixtures sintéticas e bloqueios G9.3.

## 9. Migração de `auth.py`

`auth.py` continua a criar o Dashboard legado, importar módulos concretos, carregar configuração de sessão/OAuth e inicializar schemas. `core.dashboard_lab.create_modular_dashboard_lab_app` é uma composição laboratorial separada: adapta a sessão e autorização existentes, regista o blueprint Support por `PluginContext` e não importa `auth.py` nem executa inicializadores. O runner seleciona `legacy` (predefinido) ou `modular` por `FLAREBO_BOOTSTRAP`; o modo modular atual cobre Support/Tickets e não substitui as restantes rotas.

O adapter ainda delega em `clients.py` para identidade/contexto/permissões e em `support.py` para políticas e rotas. OAuth, callbacks, clientes, alojamentos, delegações, revogações, inventário, auditoria geral, navegação completa, Email, Filer, SQL, Ticker, monitorização, CSP de produção e inicialização operacional continuam legados ou fora da composição. Antes de promover: extrair adapter de sessão/CSRF que preserve cookies e rotação, inventariar endpoints/consumidores, migrar grupos de blueprints sem duplicação e provar paridade por fixtures sintéticas. O bootstrap publicado permanece inalterado.
