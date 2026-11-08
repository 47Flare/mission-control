# Contratos públicos do Core — API v1

Versão inicial: **1.0.0**. Implementação em `core/contracts.py` e `core/plugins.py`.

## Compatibilidade

Cada fonte declara `PluginManifest(name, version, api_min, api_max, dependencies)`. O manager valida o intervalo SemVer `major.minor.patch` contra `CORE_API_VERSION` antes de chamar o loader. Names têm de ser únicos. A descoberta só regista metadados; não importa código. Plugins opcionais só são carregados quando aparecem em `enabled_plugins`.

## Contratos de segurança

- `Identity` é uma identidade autenticada já estabelecida pelo Core; um plugin não pode fabricar uma sessão Core.
- `ClientContext` distingue conta proprietária e conta de acesso e explicita delegação. `HostingContext` é resolvido pelo Core.
- `AuthorizationRequest` transporta permissão e contexto server-side. O `AuthorizationService` devolve decisão, não delega autorização ao menu/rota.
- `DelegationService.revalidate` permite verificar uma concessão no ponto de uso. Decisões sensíveis devem ser revalidadas junto à operação e não apenas no render da página.
- `AuditSink` recebe evento e campos estruturados; segredos, tokens, cookies e dados pessoais desnecessários não devem ser incluídos.
- `CoreConfig` é namespaced por nome de plugin; ausência de configuração devolve mapa vazio. Não usar parâmetros HTTP como configuração confiável.
- `PluginContext` só expõe serviços Core e registo staged de blueprint, menu e permissão. Registos são publicados depois de `register` e `initialize` concluírem sem exceção.

## Lifecycle

`discover(sources)` → valida metadados sem executar loaders. `activate(enabled)` calcula dependências e carrega apenas o conjunto explicitamente ativado. Dependência ausente/desativada e ciclo são erros de configuração. Falha de inicialização marca o plugin como `failed`, audita apenas o tipo da exceção e descarta os registos staged; plugins independentes continuam. `shutdown()` percorre instâncias em ordem inversa. Desativação dinâmica não é suportada: reiniciar sem o plugin.

## Regras de compatibilidade para agentes

1. Não importar `auth.py`, criar schema, iniciar threads ou contactar serviços no import do módulo do plugin.
2. Declarar dependências e intervalo da API no manifesto; o loader/factory deve ser lazy.
3. Obter identidade, contextos e decisões do Core; não criar checks paralelos nem confiar em IDs vindos do browser.
4. Registar blueprints, menu e permissões em `register`; inicializar recursos explicitamente em `initialize` e libertá-los em `shutdown`.
5. Falha de serviço ou configuração deve manter o módulo desligado e não bloquear o Core.
6. Testar plugin isolado com fakes e testar ausência/incompatibilidade sem importar o plugin.

## Limites da v1

O manager é infraestrutura inicial, não adaptador do dashboard existente. Blueprints Flask são registados no app na ativação; não se oferece isolamento de processo, rollback de side effects arbitrários de `initialize`, hot reload ou hot disable. A composição deve correr em processo controlado e os plugins devem manter `initialize` sem efeitos externos não autorizados. Registo em blueprint deve usar endpoint namespaced para evitar colisões. Alterações incompatíveis exigem nova versão major.
