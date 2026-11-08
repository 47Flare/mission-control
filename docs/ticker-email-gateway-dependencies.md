# Ticker — mapa de dependências G30-K

## Fronteiras externas

| Dependência | Contrato público consumido pelo Ticker | Import interno do plugin externo? |
|---|---|---|
| Core / autenticação / autorização | `CoreAuthorizationPort` e `CoreRouteAuthorization` | Não. Core fornece identidade autenticada e revalida permissões, delegação e revogação na transação. |
| Support Center | `SupportCenterPort` | Não. O adaptador recebe a Unit of Work do Ticker e chama a API pública do Support; as rotas e o esquema interno não são importados. |
| Maily | `MailServicePort` e `InboundTransportPort` | Não. Maily é dono da caixa, credenciais e identidade de envio; Ticker não importa `email_manager`, `mail_lab_engine` ou adaptadores Stalwart. |
| Flask/host UI | `CoreRouteAuthorization` e `TickerAdminInterface` | Não. O host decide registo de rotas e sessão; o Ticker não cria autenticação paralela. |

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
| Rotas e interface de administração | `web_contracts.py`; sem implementação ou registo de rotas nesta entrega |
| Workers | `workers.py`; estado parado, implementação ausente e ativação recusada |
| Testes sintéticos | `tests/test_ticker_gateway_service.py`, `tests/test_ticker_gateway_plugin.py`, fixtures Ticker já presentes na central |

## Grafo de imports do runtime

```text
__init__ -> models -> idempotency
__init__ -> plugin -> configuration, errors, models, service, workers
service -> models, parsing
parsing -> models
ports -> audit, idempotency, models, queue
queue -> models
web_contracts -> typing
```

Não há aresta para `auth.py`, `clients.py`, `support.py`, `email_manager.py`, `mail_lab_engine.py` ou `stalwart_write.py`. Não foram encontrados ciclos entre módulos do pacote. O entry point não carrega Flask, não abre sockets, não inicia threads e não lê configuração global.

## Estado de disponibilidade

- **Ticker isolado/desativado:** plugin inicializa sem adapters; operações retornam `disabled`, sem tocar armazenamento.
- **Maily ausente:** o plugin continua a inicializar e a usar capacidades de ingestão/triagem; delivery retorna indisponibilidade controlada quando solicitada.
- **Support ausente:** mensagens não podem ser associadas/criar tickets; ficam em triagem se o ledger estiver disponível. Falha transitória do adapter aborta a transação e retorna código seguro, sem marcar origem como processada.
- **Core ausente:** não há autorização; processamento automático não associa nem cria tickets. Funcionalidades que exigem autorização ficam indisponíveis ou em triagem.
- **Workers:** nenhum worker é criado; `workers_enabled=True` e `WorkerRuntime.start()` falham explicitamente.
- **Rotas/UI:** apenas contratos; a integração posterior deve ser fornecida pelo host/Inter. Não há blueprint silencioso.

## Eventos

Não são usados eventos internos nem broker. As operações de ingestão requerem atomicidade com o Support Center; um evento em memória ou envio direto a broker poderia perder a sincronização entre ticket, mensagem e reserva. Reavaliar apenas se o Core disponibilizar transactional outbox/eventos duráveis e existir consumidor independente com deduplicação.
