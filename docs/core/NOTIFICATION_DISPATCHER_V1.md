# Atlas Core — Notification Dispatcher v1.0

**Extensão aditiva ao Plugin Contract v1.0 / Core API 1.1.0.** Não altera os contratos base. Implementada e publicada no standalone DEV como `atlas-notification-dispatcher-00eeb25`; release record: [`atlas-notification-dispatcher-00eeb25.md`](releases/atlas-notification-dispatcher-00eeb25.md). A unidade worker e o heartbeat foram confirmados no host. Plugins continuam a precisar de declarar uma política aprovada `notification_events` para produzir notificações.

## Fronteira

O plugin publica eventos através de `context.events`. O Core valida o evento, guarda-o na outbox privada e o worker supervisionado reconhece apenas declarações de notificação aprovadas pelo host. O Core resolve destinatários e revalida associação, estado da conta, serviço e capacidade antes de criar a notificação e novamente antes de cada entrega de email. Os plugins nunca consultam utilizadores, emails, sessões ou a SQLite do Core.

Não se aceitam destinatários, utilizadores, contas ou URLs de callback escolhidos pelo payload. O plugin não envia SMTP. O template `core.notification.generic.v1` é propriedade do Core e produz texto simples e HTML escapado. Campos, tipos e variáveis obrigatórias são declarados no manifesto; HTML do plugin nunca é interpretado. O email usa o mailer privado do Core, remetente `support@47flare.com` e TLS com validação do certificado.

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
    "body_field_types": {"resource_id": "string", "status_code": "integer"},
    "required_body_fields": ["resource_id"],
    "channels": ["in_app", "email"],
    "suppression_field": "notifications_suppressed",
    "resource_field": "resource_id"
  }]
}
```

`event` tem de constar em `events`; `permission` em `permissions`; `service_key` em `services`. Os canais suportados nesta versão são `in_app` e `email`. Os níveis são `info`, `success`, `warning` e `critical`. Os títulos têm traduções PT/EN. `body_fields` aceita apenas nomes de campos escalares do payload e não executa templates. `body_field_types` declara o tipo dos campos; `required_body_fields` exige um subconjunto deles na publicação. O Core valida esses valores no evento e no preview. `suppression_field` permite ao plugin sinalizar uma supressão funcional; o Core aplica também silenciamentos administrativos. `resource_field` identifica o alvo para silenciamento. Um plugin não pode anunciar eventos de outro plugin.

Em eventos notificáveis de pedido, use `context.notifications.publish(event_type, idempotency_key=..., payload=...)`. A API restringe o evento e vincula a permissão ao manifesto; a conta vem da sessão e é revalidada. `context.events` mantém-se para eventos técnicos/genéricos e compatibilidade. Para tarefas periódicas, use `context.notifications.publish_from_worker(...)`; o Core valida conta, serviço ativo, permissão e composição aplicada. O retorno só confirma entrada idempotente na outbox.

Em tarefa periódica, o SDK fornece o mesmo `emit`, mas só no processo worker do host. O payload inclui `account_id`; o Core resolve a associação através do `service_key` da política de notificação aprovada no manifesto e valida que existe exatamente uma associação ativa para essa conta e plugin. Um `service_id` concreto continua aceite para compatibilidade e é validado pelo host. A resolução falha fechada se não existir uma associação ativa única. O worker só executa a composição Desired/Applied confirmada. O plugin continua responsável por obter e validar a propriedade do recurso dentro do seu próprio armazenamento antes de emitir o evento.

## Entrega e autorização

1. O evento é validado e persistido de forma idempotente na outbox.
2. O dispatcher escolhe apenas políticas de notificações da composição ativa; eventos genéricos sem política continuam na outbox e não são interpretados como notificações.
3. O Core exige que o serviço declarado esteja associado e ativo na conta.
4. O diretório host-owned resolve utilizadores ativos associados à conta. Clientes só recebem a notificação quando a permissão efetiva atual está ativa, considerando membership, grants, package ceiling e overrides `deny`. Superadmins ativos são destinatários administrativos e têm preferências globais próprias.
5. O Core cria registos de inbox e, segundo preferências, consentimento de email e silenciamentos, uma entrega durável.
6. Imediatamente antes de enviar, revalida plugin ativo, associação de serviço, utilizador, email atual, membership/grant, preferência e silenciamento.

Revogar acesso ou desativar o serviço cancela entregas ainda pendentes para os pedidos seguintes. Não cancela uma transmissão SMTP que já esteja em curso.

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

Limitações da v1: sem confirmação de entrega final SMTP, sem reconstrução automática de submissões `uncertain`, sem retenção/limpeza configurável da inbox, sem push e sem UI para reprocessar manualmente falhas/estados incertos. `email_templates` permanece metadata declarativa; as políticas usam títulos bilingues, campos allowlisted e o renderer Core versionado `core.notification.generic.v1`, em texto simples e HTML escapado. Não existe HTML fornecido por plugins. Eventos de notificação estão limitados a 120 eventos por janela de 5 minutos, por plugin e conta; repetições idempotentes não consomem quota. O limite é atómico na outbox e as rejeições produzem auditoria sanitizada. A área administrativa oferece catálogo, preview PT/EN e test-send apenas para destinatário sintético `.example.test`; este domínio não é uma caixa de entrega real, portanto o test-send sintético valida o percurso e não entrega numa inbox.

O mailer transacional do Core usa o mesmo transporte SMTP TLS privado para convites e recuperação de password. Esses templates de segurança são atualmente strings versionadas no código, com idioma de destinatário isolado (preferência global explícita, idioma da conta quando aplicável e fallback PT-PT/browser), mas ainda não integram o catálogo administrativo genérico de notificações. O Core aceita convites/reset apenas através das rotas host-owned, nunca como pedido livre do plugin.
