# 47Flare Core Plugin Contract v1

**Versão congelada:** Core API `1.1.0` (major 1). Este é o contrato normativo para Filer, Maily, SQL-Eler, Ticker e novos plugins. Em caso de divergência, este documento e `core/contracts.py`/`core/plugins.py` prevalecem sobre especificações históricas dos agentes.

## 1. Fronteira e confiança

- Plugins executam no mesmo processo Python do Core. Não existe isolamento de processo, sandbox ou proteção contra código Python malicioso.
- O host mantém uma allowlist de plugins confiáveis e fornece `PluginSource` com loader/factory explícito. Não se varrem diretórios, não se executam entrypoints de metadados arbitrários e não se importa código apenas porque existe um pacote.
- A factory pública `create_core_app(...)` cria uma aplicação Flask nova, instala middleware Core, descobre metadados, ativa apenas IDs explicitamente autorizados e só devolve a app após composição concluída.
- `auth.py` continua legado. Este contrato não declara que o Dashboard atual já usa esta factory.

## 2. Manifesto

`PluginManifest` é o manifesto versionado único. O identificador é `name`, minúsculo, estável e único. Usar exatamente estes IDs para os plugins atuais: `filer`, `maily`, `sql-eler`, `ticker`.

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

## 3. Interfaces públicas

As definições normativas estão em `core/contracts.py`:

- `Identity(subject_id, account_id, role, authenticated)` — identidade derivada da sessão autenticada pelo host.
- `ClientContext(owner_account_id, access_account_id, delegated)` e `HostingContext(hosting_id, owner_account_id)` — resolvidos no servidor; IDs enviados pelo browser não são autoridade.
- `AuthorizationRequest(identity, permission, client, hosting, resource_id)` e `AuthorizationDecision(allowed, reason, delegation_id)`.
- `CoreServices(identity, authorization, audit, secrets, delegation, client_context, hosting_context, plugin_ports)` — portas tipadas fornecidas pelo host. `secrets` é opcional e separado da configuração normal. `plugin_ports` é um mapa opcional de capacidades funcionais nomeadas pelo ID canónico do plugin; contém apenas serviços injetados pelo composition root confiável, nunca valores fornecidos pelo browser nem configuração/secrets.
- `AuditSink.emit(event, fields)` — campos estruturados, sanitizados e sem segredos, tokens, cookies ou payloads desnecessários.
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

- Cada blueprint declara a permissão Core obrigatória com `context.add_blueprint(bp, permission="module:action")`.
- O Core valida identidade, resolve contexto cliente e `hosting_id` server-side quando presente, e chama `AuthorizationService.authorize` em todas as rotas desse blueprint.
- Blueprints com políticas diferentes devem ser separados por permissão. A granularidade por endpoint não está disponível nesta versão.
- Permissões usam `module:action`, por exemplo `email:view`, `email:manage`, `databases:view`, `files:view`, `tickets:manage`.
- Menu exige `key`, labels PT/EN, endpoint Flask namespaced e permissão. A permissão tem de estar registada. Menu é apresentação, nunca autorização.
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
3. Validar nomes de blueprints/menu/permissões antes de `initialize`.
4. Chamar `initialize` e então registar blueprints numa app Flask nova ainda não disponibilizada.
5. Publicar menu/permissões apenas depois do registo de rotas; confirmar endpoints do menu.
6. Se falha normal de init, chamar `shutdown` best-effort, descartar staging, marcar `failed` e permitir plugins independentes.
7. Se o registo efetivo de blueprint falha após começar a montagem, chamar cleanup best-effort e abortar `create_core_app`. A factory não devolve nem serve uma app parcialmente montada. Não se promete rollback do objeto Flask interno nem de efeitos externos arbitrários do plugin; por isso `initialize` não pode executar tais efeitos.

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

`auth.py` continua a criar o Dashboard legado, importar módulos concretos, carregar configuração de sessão/OAuth e inicializar schemas. A migração começa extraindo identity/session/CSRF adapters, depois composição e inicialização explícita, e por fim blueprints legados agrupados em adapters. Cada etapa preserva endpoint, método, CSRF, CSP, sessão, OAuth, autorização, delegações e revogação com testes de compatibilidade. Até essa validação, `auth.py` permanece o bootstrap corrente e não é substituído por `create_core_app`.
