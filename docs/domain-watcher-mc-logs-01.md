# MC-DOMAIN-LOGS-01 — implementação e validação

Data: 28-11-2026  
Branch: `feature/domain-watcher`  
Commit publicado: `a172dbefd978e456ab880c7e85b95194802333f9`  
Wheel candidata: `47flare_domain_watcher-0.2.6-py3-none-any.whl`  
SHA-256: `ca3e07171957aa93e119129ee5164565f5116bbaafabe8d2985a9e9c4ba8e883`

## Contrato

O contrato oficial está em `47Flare/mission-control`, branch `feature/mc-logs-02`, commit `e343230441e9cad51b2150ab906e6545212dd2de`, ficheiro `docs/core/PLUGIN_AUDIT_LOG_CONTRACT_V1.md`. A release que o disponibiliza é `atlas-mc-logs-02-a4c7ea7`, commit Core `a4c7ea7ed1ae4c467b48a502dd9a3bfa2dbe7cd5`. A identidade de origem, ator, conta autenticada e correlation ID pertencem ao Core; o plugin não os inventa nem os envia.

O adapter `domain_watcher.audit.DomainAudit` usa exclusivamente `context.services.audit.emit` e `emit_log`. Os códigos são prefixados pelo Core com `domain-watcher.`. Incidentes, configuração e recusas explícitas usam o stream durável `audit`; falhas de probe, mudanças de estado e falhas de operação/entrega usam `log` técnico best-effort. Metadados ficam limitados aos tipos e nomes aceites pelo Core; IDs são hash curtos e não se emitem URLs, FQDN, contas, payloads ou texto de exceção.

Eventos auditáveis: `incident.opened`, `incident.resolved`, `configuration.changed`, `operation.denied`. Eventos técnicos: `domain.state_changed`, `probe.failed`, `operation.failed`, `event.delivery_failed`. Uma resposta HTTP normal bem-sucedida não emite evento. `UNKNOWN` por falha dos controlos de observabilidade não se torna falha do website.

## Fluxo de notificações

As notificações existentes continuam a usar `context.events` e a outbox idempotente. Os eventos de audit/log não são enviados por `context.events`. Uma falha de publicação Core Events deixa o item pendente para retry e tenta registar uma única falha inicial no stream técnico, sem incluir o payload nem cada repetição. Não foi criado transporte próprio nem enviado email.

Limite do contrato: `AuditSink.emit` não tem chave de idempotência nem transação comum com a store do plugin. No ciclo normal, só as transições já persistidas emitem `incident.opened`/`incident.resolved`, sem duplicação por cada probe. Uma queda do processo entre o commit do estado e a escrita no Core pode perder essa auditoria de transição; não foi criada uma outbox paralela. Uma futura emissão idempotente fornecida pelo Core seria melhoria opcional.

## Testes

- Suite completa do repositório: 1.166 testes aprovados, 17 ignorados. A suite foi executada antes de acrescentar o último teste de retry; a alteração posterior foi apenas a cobertura de teste.
- Suite focada Domain Watcher, adapters Core, SQLite e auditoria: 59 testes aprovados, incluindo o novo retry de falha do Core Events.
- `git diff --check`: aprovado.
- Wheel construída com `uv build`; manifesto `domain-watcher` 0.2.6, módulo `audit.py` e entry point presentes. Hash acima confirmado localmente.
- Testes sintéticos confirmam abertura e recuperação auditadas uma vez, falhas e transições sem dados crus, ausência de eventos em HTTP 200 normais, `UNKNOWN` sem incidente falso e notificações retidas/repetidas sem duplicação.

## Estado DEV e bloqueio de publicação da wheel

Pelo comando oficial `plugin-dev.ps1 status`, o DEV está na release Core `atlas-mc-logs-02-a4c7ea7`; Core e worker ativos, health HTTP 200. O Plugin Manager mantém Domain Watcher **0.2.5** `Desired=Applied=Active`. A branch e commit 0.2.6 foram publicados no GitHub e confirmados pela API oficial.

`plugin-dev.ps1 verify` confirmou o SHA-256. O deploy foi tentado pelo fluxo oficial com predecessor 0.2.5 e commit fonte publicado. O helper parou antes de transferência/alteração do host: arquiva o repositório completo e executa `pip wheel` na raiz do arquivo, onde não existe `pyproject.toml`; o Domain Watcher tem o projeto em `domain_watcher/pyproject.toml`. O helper não oferece parâmetro de subdiretório de pacote. Assim, o deploy não alterou o Core, a composição, os outros plugins nem os dados; o estado foi consultado novamente e continua 0.2.5 ativo.

Desbloqueio requerido ao responsável MC-DEVOPS/integração: atualizar o helper host-owned para aceitar um subdiretório de distribuição, construir a wheel dentro desse diretório a partir do commit publicado e comparar o payload contra a wheel fornecida antes do mesmo executor host-owned. Não usar instalação manual, não editar catálogo privado e não invocar o executor diretamente.

Como a wheel 0.2.6 não foi instalada, o caminho live `incidente → Core → Central Logs` ainda não foi exercitado no DEV. A Central Logs permanece disponível na rota Superadmin `/dashboard/admin/logs-audit`, mas não foi consultada com sessão autenticada nesta missão. O resultado atual é implementação e validação sintética completas; publicação Git concluída; instalação DEV e validação live bloqueadas pelo limite concreto do helper.
