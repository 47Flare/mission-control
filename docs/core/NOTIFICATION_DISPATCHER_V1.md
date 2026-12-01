# Atlas Core — Notification Dispatcher v1.0

**Extensão aditiva ao Plugin Contract v1.0 / Core API 1.1.0.** Não altera os contratos base. Implementada e publicada no standalone DEV como `atlas-notification-dispatcher-00eeb25`; release record: [`atlas-notification-dispatcher-00eeb25.md`](releases/atlas-notification-dispatcher-00eeb25.md). A unidade worker e o heartbeat foram confirmados no host. Plugins continuam a precisar de declarar uma política aprovada `notification_events` para produzir notificações.

## Fronteira

O plugin publica eventos através de `context.events`. O Core valida o evento, guarda-o na outbox privada e o worker supervisionado reconhece apenas declarações de notificação aprovadas pelo host. O Core resolve destinatários e revalida associação, estado da conta, serviço e capacidade antes de criar a notificação e novamente antes de cada entrega de email. Os plugins nunca consultam utilizadores, emails, sessões ou a SQLite do Core.

Não se aceitam destinatários, utilizadores, contas ou URLs de callback escolhidos pelo payload. O plugin não envia SMTP. O modelo de notificação renderizado é texto simples: os campos são explicitamente enumerados no manifesto; não existe HTML arbitrário. O email usa o mailer privado do Core, remetente `support@47flare.com` e TLS com validação do certificado.

## Política declarativa

IDs em `events` continuam compatíveis com o contrato anterior. Uma notificação só é ativada se existir também uma entrada `notification_events` validada, e a distribuição estiver instalada, ativa e aprovada pelo host:

```json
{
  "events": ["demo.incident.opened"],
  "notification_events": [{
    "event": "demo.incident.opened",
    "permission": "demo:view",
    "service_key": "demo.inventory",
    "severity": "warning",
    "title": {"pt": "Incidente confirmado", "en": "Incident confirmed"},
    "body_fields": ["resource_id", "status_code"],
    "channels": ["in_app", "email"],
    "suppression_field": "notifications_suppressed",
    "resource_field": "resource_id"
  }]
}
```

Cada campo é obrigatório. `event` tem de constar em `events`; `permission` em `permissions`; `service_key` em `services`. Os canais suportados nesta versão são `in_app` e `email`. Os níveis são `info`, `success`, `warning` e `critical`. Os títulos têm traduções PT/EN. `body_fields` aceita apenas nomes de campos escalares do payload e não executa templates. `suppression_field` permite ao plugin sinalizar uma supressão funcional; o Core aplica também silenciamentos administrativos. `resource_field` identifica o alvo para silenciamento. Um plugin não pode anunciar eventos de outro plugin.

Em eventos de pedido, use `context.events.emit(event_type, payload, idempotency_key)` ou `context.events.publish(..., permission=...)`. A permissão gravada tem de corresponder à política declarada. O publisher deriva a conta da sessão ativa e revalida a autorização.

Em tarefa periódica, o SDK fornece o mesmo `emit`, mas só no processo worker do host. O payload inclui `account_id`; o Core resolve a associação através do `service_key` da política de notificação aprovada no manifesto e valida que existe exatamente uma associação ativa para essa conta e plugin. Um `service_id` concreto continua aceite para compatibilidade e é validado pelo host. A resolução falha fechada se não existir uma associação ativa única. O worker só executa a composição Desired/Applied confirmada. O plugin continua responsável por obter e validar a propriedade do recurso dentro do seu próprio armazenamento antes de emitir o evento.

## Entrega e autorização

1. O evento é validado e persistido de forma idempotente na outbox.
2. O dispatcher escolhe apenas políticas de notificações da composição ativa; eventos genéricos sem política continuam na outbox e não são interpretados como notificações.
3. O Core exige que o serviço declarado esteja associado e ativo na conta.
4. O diretório host-owned resolve utilizadores ativos associados à conta. Clientes só recebem a notificação quando a permissão efetiva atual está ativa, considerando membership, grants, package ceiling e overrides `deny`. Superadmins ativos são destinatários administrativos e têm preferências globais próprias.
5. O Core cria registos de inbox e, segundo preferências, consentimento de email e silenciamentos, uma entrega durável.
6. Imediatamente antes de enviar, revalida plugin ativo, associação de serviço, utilizador, email atual, membership/grant, preferência e silenciamento.

Revogar acesso ou desativar o serviço cancela entregas ainda pendentes para os pedidos seguintes. Não cancela uma transmissão SMTP que já esteja em curso.

## Extensão candidata 1.1 (opt-in): elegibilidade financeira e audiência explícita

Implementa `NOTIFICATION_DELIVERY_GUARD_CONTRACT_VERSION = 1.1.0`. A extensão só entra em vigor para um evento depois de o host aprovar explicitamente o guard, tipo Registry e audiência; eventos sem esses campos conservam a política anterior.

Esta extensão é aditiva e requer aprovação host-owned por evento. Um manifesto pode declarar `delivery_guard`, `resource_type` e `admin_recipients`; a entrada correspondente em `plugins.json` tem de repetir os três valores exatamente. O tipo tem de existir em `resource_registry.types`. A declaração do plugin não aprova a si própria e não altera as políticas dos eventos existentes.

Quando `delivery_guard` está aprovado, o Core exige também um recurso Registry ativo que corresponda exatamente a conta, plugin, associação de serviço, tipo e ID canónico. Antes de criar inbox e novamente imediatamente antes do handoff ao email, o worker chama o guard registado pelo plugin com contexto mínimo: evento, plugin, conta, tipo de evento, serviço, permissão, recurso canónico, referência opaca da notice e canal. Payload, montantes, endereços, mensagens e dados de clientes não são enviados ao guard. O plugin resolve a referência no seu próprio armazenamento e revalida o estado financeiro atual.

O resultado é `NotificationEligibilityDecision(eligible, code)`. Os códigos aceites são enums allowlisted; exceções, recursos ausentes/inativos, referências inválidas, resultado não tipado ou guard não carregado recusam a entrega. O Core limita a execução do guard a 1 segundo e a duas verificações concorrentes; timeout ou saturação falham fechadamente e são apresentados como `guard_timeout`/`guard_busy`. Uma execução que exceda o prazo não autoriza a entrega; o callback tem de ser síncrono, read-only e limitado ao armazenamento local do plugin. A supressão é auditada e a consulta de estado por `context.events.notification_status(event_id)` devolve apenas estado agregado por canal e motivo sanitizado, depois de revalidar identidade de cliente, permissão, conta e serviço. A consulta não devolve destinatários nem payload. Os estados são `pending`, `processing`, `partial`, `accepted`, `suppressed`, `failed` ou `uncertain`; `accepted` não prova entrega final à caixa.

`admin_recipients` é uma política do host, não uma escolha do plugin ou do payload. `none` resolve apenas clientes ativos com a permissão efetiva; `active_superadmins` resolve apenas Superadmins ativos; ausência da opção mantém a audiência legada (clientes autorizados e Superadmins ativos). A política financeira pode, assim, separar avisos de cliente e alertas administrativos em eventos e serviços próprios. Email continua globalmente desligado até autorização administrativa explícita.

A verificação imediatamente antes da entrega reduz a janela de corrida, mas não é uma transação atómica com o ledger do plugin. Um pagamento que concorra exatamente entre o guard e a aceitação do canal ainda pode vencer a verificação. O sistema não promete exactly-once nem revogação de SMTP já iniciado; o plugin deve manter estado local distinto para rascunho, aceite pelo Core, cancelado/suprimido e falha, e tratar `uncertain` como inconclusivo.

## Preferências e administração

Clientes autenticados podem consultar `/dashboard/notifications`, ler notificações e editar preferências em `/dashboard/notifications/preferences`. O âmbito da conta vem da sessão; parâmetros enviados pelo navegador não substituem esse contexto.

Superadmins consultam `/dashboard/admin/core/notifications`, gerem preferências administrativas, aplicam/removem silenciamentos e controlam o interruptor global de email. A operação exige a autorização administrativa do Core e CSRF em todas as escritas.

Por omissão, `in_app` está ativo e email está desativado. O interruptor de email também fica desativado na instalação. Para permitir email, o Superadmin ativa o canal e o host tem de possuir a configuração `FLAREBO_SMTP_USERNAME`/`FLAREBO_SMTP_PASSWORD` já aprovada. Não introduza credenciais em Git, argumentos, logs ou configuração do plugin. Esta missão não valida nem altera credenciais SMTP de produção e não envia emails reais.

## Estados, retries e idempotência

- Outbox de evento: `pending`, `delivering`, `delivered`, `failed`.
- Entrega email: `disabled`, `queued`, `sending`, `accepted`, `failed`, `uncertain`, `cancelled`.
- Falha temporária recebe backoff exponencial limitado e limite de tentativas.
- Rejeição permanente termina em `failed`.
- Desligar email pausa filas ainda `queued`; reativar volta a enfileirar as entregas `disabled`.
- Um crash durante submissão SMTP deixa `uncertain`; não é reenviado automaticamente porque o servidor pode já ter aceite a mensagem. `accepted` significa aceite pelo transporte SMTP, não entrega confirmada na caixa.
- IDs de notificação e `Message-ID` determinísticos impedem duplicação local. SMTP não oferece exatamente-uma-entrega ao destinatário.
- Auditoria guarda referências por hash, estado e códigos de erro sanitizados; não grava corpos, endereços ou tokens nos logs. Os endereços são resolvidos novamente no momento do envio e não são persistidos na fila de notificações.

O serviço corre no processo `47flare-core-plugin-worker.service`, sob a mesma composição aprovada do Core. O worker grava um heartbeat e estado sanitizado (`ok`/`error`) na base privada; o painel de administração apresenta o estado e a última atividade. A ausência ou antiguidade do heartbeat significa que o dispatcher não foi confirmado como saudável, mesmo se o serviço systemd disser `active`. Erros do dispatcher são isolados do Dashboard e dos callbacks periódicos; os logs operacionais contêm códigos sanitizados.

## Push e mobile

Android/iOS continuam futuros. Esta versão não regista dispositivos, não guarda tokens push, não chama APNs/FCM e não assume consentimento a partir da instalação da app. O evento e a política são transport-neutral; a interface de canal para push ainda não está implementada.

## Domain Watcher

Os IDs/payloads observados em `feature/domain-watcher` 0.2.1 incluem:

- `domain_watcher.incident.opened`: `monitor_id`, `incident_id`, `status_code`, `latency_ms`, `notifications_suppressed`.
- `domain_watcher.incident.recovered`: `monitor_id`, `incident_id`, por vezes `recovered_at`, `duration_available`, e `notifications_suppressed`.
- `domain_watcher.monitor.unknown`: `monitor_id`.
- `domain_watcher.monitor.restored`: `monitor_id`.

Eventos históricos sem `account_id` não podem ser associados retroativamente com segurança e permanecem rejeitados pelo worker. Não se deve inferir uma conta, alterar a outbox do plugin, ou ler a SQLite privada do plugin pelo Core. Novas publicações usam a política do manifesto e a associação ativa resolvida pelo host.

## Testes e limitações

Os testes sintéticos usam contas, serviços, grants e SMTP falsos. Devem cobrir publicação de evento, manifesto inválido, sessão/CSRF, duas contas, revogação, serviço inativo, preferências, silenciamento, concorrência, deduplicação, restart, retries, falhas SMTP, configuração e o estado `uncertain`. Não provocar probes, não usar destinatários reais e não enviar convites durante testes.

Limitações da v1: sem confirmação de entrega final SMTP, sem reconstrução automática de submissões `uncertain`, sem retenção/limpeza configurável da inbox, sem push e sem UI para reprocessar manualmente falhas/estados incertos. `email_templates` permanece metadata sem renderer comum; as políticas desta extensão usam títulos bilingues e campos escalares allowlisted num template Core de texto simples. Não existe HTML fornecido por plugins.
