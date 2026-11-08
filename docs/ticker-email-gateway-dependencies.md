# Ticker — mapa de dependências G31-K

## Fronteiras externas

| Dependência | Contrato público consumido pelo Ticker | Import interno do plugin externo? |
|---|---|---|
| Core / autenticação / autorização | `CoreAuthorizationPort` e `CoreRouteAuthorization` | Não. Core v1 protege rotas e fornece identidade de sessão. O adapter específico para autorização de mensagens/contactos e transação com tickets fica injetado pelo host. |
| Support Center | `SupportCenterPort` | Não. O adaptador recebe a Unit of Work do Ticker e chama o contrato público de Support; as rotas e o esquema interno não são importados. A transação partilhada requer implementação do host. |
| Maily | `MailServicePort` e `InboundTransportPort` | Não. Maily é dono da caixa, credenciais e identidade de envio; Ticker não importa `email_manager`, `mail_lab_engine` ou adaptadores Stalwart. |
| Flask/host UI | Core `PluginContext` e contratos `TickerAdminInterface` | Não. O host decide ativação e sessão; o Ticker não cria autenticação paralela. |

## Integração Core Plugin Manager v1

`ticker_gateway/manifest.json` declara `name`, versão, `entrypoint`, intervalo Core API `1.1.0` e `dependencies: []`. Maily e Support são adapters opcionais, não dependências de registry. O JSON usa uma lista para `dependencies`; ao construir o `PluginManifest` Python, o composition root converte-a para tuplo e associa um loader lazy ao entrypoint. O loader importa Ticker apenas quando o registry ativa o nome `ticker`.

`create_plugin()` devolve `TickerCoreV1Adapter`, que implementa os hooks `register(context)`, `initialize(context)` e `shutdown(context)` delegando no `TickerPlugin`; não importa `core.*`. `register` lê apenas o mapa namespaced entregue pelo Core, regista blueprint com permissão canónica `ticker:manage`, declara a permissão e item de navegação com chave e rótulos PT/EN. O Core faz a autorização server-side por pedido. `initialize` não inicia recursos externos; `shutdown` é idempotente e não inicia workers. A desativação é feita omitindo `ticker` de `enabled_plugins` no registry; hot-disable não existe no Core v1.

O Core Manager exige que `ticker` conste de `trusted_plugins`. Isto é decisão de confiança do host, não metadado que o próprio plugin possa conceder a si mesmo. Na referência `a1f3992`, `create_core_app()` aceita e encaminha `trusted_plugins`, além de exigir um protetor CSRF para o manager. Ticker não altera nem contorna essas proteções.

A rota `/admin/ticker/status` é apenas GET de administração e responde `disabled`/`degraded` quando o plugin está desligado ou faltam capacidades. O guard Core exige identidade autenticada e a permissão `ticker:manage`; o host Core v1 aplica também CSRF a métodos mutáveis. Não há rota mutável que necessite CSRF nesta entrega. Não existe interface de triagem ainda. Core config usa `CoreConfig({'ticker': {...}})`; as chaves reconhecidas são booleanas `enabled`, `automatic_processing`, `automatic_delivery`, `workers_enabled`. Workers ainda não implementados são sempre recusados.

O `CoreAuthorizationPort` de tickets/email continua a ser um adapter de domínio injetado pelo host. Core API v1 fornece identidade de pedido e autorização de rotas, mas não define autenticação de identidade de email/contactos nem uma transação Unit of Work partilhada com Support. Esses adapters têm de ser fornecidos pelo Inter a partir dos serviços Core/Support reais; enquanto faltarem, associação automática permanece indisponível e a mensagem é triada.

## Componentes Ticker

| Componente | Módulos |
|---|---|
| Entrada e configuração do plugin | `plugin.py`, `configuration.py`, `errors.py` |
| Gateway/orquestração | `service.py`, `models.py` |
| Parsing/normalização | `parsing.py` |
| Idempotência de entrada | `idempotency.py` |
| Fila/reserva de saída | `queue.py` |
| Auditoria transacional | `audit.py` e `GatewayUnitOfWork` |
| Contratos de adapters externos | `ports.py` |
| Rotas e interface de administração | `routes.py` cria `/admin/ticker/status` sob Core; `web_contracts.py` define o host/admin UI; triage UI não implementada |
| Workers | `workers.py`; estado parado, implementação ausente e ativação recusada |
| Testes sintéticos | `tests/test_ticker_gateway_service.py`, `tests/test_ticker_gateway_plugin.py`, fixtures Ticker já presentes na central |

## Grafo de imports do runtime

```text
__init__ -> core_adapter -> plugin -> configuration, errors, models, service, workers
__init__ -> public contract exports (configuration, ports, web_contracts)
ports -> audit, idempotency, models, queue
service -> models, parsing
parsing -> models
plugin.register -> routes -> Flask (import lazy)
plugin -> service, workers
queue -> models
web_contracts -> typing
```

Não há aresta para `core.*`, `auth.py`, `clients.py`, `support.py`, `email_manager.py`, `mail_lab_engine.py` ou `stalwart_write.py`. Não foram encontrados ciclos entre módulos do pacote. O entry point não abre sockets, não inicia threads e não lê configuração global. Flask só é importado ao chamar `register` durante ativação explícita pelo Core.

## Estado de disponibilidade

- **Ticker isolado/desativado:** plugin inicializa sem adapters; operações retornam `disabled`, sem tocar armazenamento.
- **Maily ausente:** o plugin continua a inicializar e a usar capacidades de ingestão/triagem; delivery retorna indisponibilidade controlada quando solicitada.
- **Support ausente:** mensagens não podem ser associadas/criar tickets; ficam em triagem se o ledger estiver disponível. Falha transitória do adapter aborta a transação e retorna código seguro, sem marcar origem como processada.
- **Core ausente:** não há autorização; processamento automático não associa nem cria tickets. Funcionalidades que exigem autorização ficam indisponíveis ou em triagem.
- **Workers:** nenhum worker é criado; `workers_enabled=True` e `WorkerRuntime.start()` falham explicitamente.
- **Rotas/UI:** apenas a rota administrativa de estado é implementada. Core regista a permissão/guard; páginas de triagem e projeções de Support ficam para o host/Inter. Não há blueprint silencioso.
- **Core sem Ticker:** o manifest não é auto-descoberto nem importado pelo Ticker; Core só carrega o loader quando `ticker` consta em `enabled_plugins` e `trusted_plugins`. A suite Core v1 na central confirmou arranque sem plugins e descoberta disabled sem loader.

## Eventos

Não são usados eventos internos nem broker. As operações de ingestão requerem atomicidade com o Support Center; um evento em memória ou envio direto a broker poderia perder a sincronização entre ticket, mensagem e reserva. Reavaliar apenas se o Core disponibilizar transactional outbox/eventos duráveis e existir consumidor independente com deduplicação.
