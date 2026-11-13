# Ticker — mapa de dependências e runtime

## Fronteiras externas

| Dependência | Contrato consumido | Import interno? |
|---|---|---|
| Core | `IdentityService`, `AuthorizationService`, `ClientContext`, CSRF e `PluginContext` | Não. Identidade, autorização e CSRF são sempre do host. |
| Persistência | `TicketRepository`; store SQLite dedicada e preparada explicitamente | Não. A store só é montada se o host injetar uma porta autorizada. |
| IMAP | `IMAPTransport` sobre IMAP SSL/STARTTLS | Não. Não usa APIs Stalwart nem estado Maily. |
| SMTP | `SMTPTransport` sobre SMTP SSL/STARTTLS | Não. Segredos vêm do SecretProvider; aceita/rejeita/incerto não significa entrega. |
| UI | `ticket_routes.py` e templates no package | Não. Rotas só montam com serviço de tickets e portas Core disponíveis. |
## Integração Core Plugin Manager v1

`ticker_gateway/manifest.json` declara `name`, versão, `entrypoint`, intervalo Core API `1.1.0` e `dependencies: []`. Maily e Support não são dependências nem requisitos: o plugin usa IMAP/SMTP e store próprias. O JSON usa uma lista para `dependencies`; ao construir o `PluginManifest` Python, o composition root converte-a para tuplo e associa um loader lazy ao entrypoint. O loader importa Ticker apenas quando o registry ativa o nome `ticker`.

`create_plugin()` devolve `TickerCoreV1Adapter`, que implementa `register`, `initialize` e `shutdown`; não importa `core.*`. `register` usa policies explícitas do Core. Só monta rotas de tickets quando recebe storage port autorizada. O Core revalida grants e CSRF; o plugin verifica conta/recurso. O lifecycle não inicia transportes nem workers. Desativar significa omitir `ticker` da nova composição.

O Core Manager exige que `ticker` conste de `trusted_plugins`. Isto é decisão de confiança do host, não metadado que o próprio plugin possa conceder a si mesmo. Na referência `a1f3992`, `create_core_app()` aceita e encaminha `trusted_plugins`, além de exigir um protetor CSRF para o manager. Ticker não altera nem contorna essas proteções.

A rota `/admin/ticker/status` é GET. As rotas de ticket incluem criação, listagem, detalhe, resposta, nota interna e atualização administrativa; todos os POST usam o CSRF do host. A configuração declarativa de campos e a UI do Core ainda não existem. Workers supervisionados não foram implementados.

O adapter de autorização de tickets usa Core identity, authorization e contexto resolvido. A associação de identidade de email/contacto necessita de uma porta confiável ainda não fornecida pelo Core. Os adapters IMAP/SMTP existem, mas não arrancam no lifecycle. O worker supervisionado e a outbox durável aguardam contratos host.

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
| Rotas e interface | `routes.py`, `ticket_routes.py`, templates de cliente/admin; triage/reconciliação email ainda não expostas na UI |
| Workers | `workers.py`; estado parado, implementação ausente e ativação recusada |
| Domínio e UI | `tickets.py`, `ticket_routes.py`, templates em `ticker_gateway/templates/ticker/` |`r`n| Transportes | `imap_smtp.py`; polling explícito e SMTP sem retry automático |`r`n| Testes sintéticos | `tests/test_ticker_*.py`, fixtures Ticker |

## Grafo de imports do runtime

```text
__init__ -> core_adapter -> plugin -> configuration, errors, models, service, workers, imap_smtp
plugin.register -> ticket_authorization, tickets, ticket_routes -> Flask (lazy)
ticket_routes -> tickets, templates/ticker/*
imap_smtp -> models, parsing (polling is explicit)
__init__ -> public exports (tickets, IMAP/SMTP, ports, configuration)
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
- **Maily ausente:** não afeta o Ticker; os adapters próprios IMAP/SMTP são independentes.
- **Support ausente:** não afeta o domínio Ticker, que mantém a sua store e regras próprias.
- **Core ausente:** não há autorização; processamento automático não associa nem cria tickets. Funcionalidades que exigem autorização ficam indisponíveis ou em triagem.
- **Workers:** nenhum worker é criado; `workers_enabled=True` e `WorkerRuntime.start()` falham explicitamente.
- **Rotas/UI:** lista, detalhe, abertura, resposta e gestão de tickets estão implementados e só montam com ports aprovadas; triagem/reconciliação email não têm UI.
- **Core sem Ticker:** o manifest não é auto-descoberto nem importado pelo Ticker; Core só carrega o loader quando `ticker` consta em `enabled_plugins` e `trusted_plugins`. A suite Core v1 na central confirmou arranque sem plugins e descoberta disabled sem loader.

## Eventos

Não são usados eventos internos nem broker. As operações de ingestão requerem atomicidade com o Support Center; um evento em memória ou envio direto a broker poderia perder a sincronização entre ticket, mensagem e reserva. Reavaliar apenas se o Core disponibilizar transactional outbox/eventos duráveis e existir consumidor independente com deduplicação.
