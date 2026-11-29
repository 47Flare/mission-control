# Capacidades operacionais partilhadas dos plugins

> **Estado sincronizado:** a tabela abaixo é um snapshot de implementação/branch, não por si só um estado operacional atual. Para a última informação consolidada e a confiança atribuída, ver [`../ECOSYSTEM_GUIDE.md`](../ECOSYSTEM_GUIDE.md). Quando uma linha diz “candidata” ou “não publicada”, isso descreve a data/branch de redação até que um registo de release posterior a atualize. Capacidades opcionais continuam sujeitas a allowlist host-owned e composição ativa.

Este documento complementa Plugin Contract v1.0 / Core API 1.1.0. Descreve capacidades e limites técnicos; a sua disponibilidade em DEV só é comprovada por release/runtime e aprovação host-owned atuais.

## Estado por contrato

| Capacidade | Estado nesta branch | Limite atual |
|---|---|---|
| Armazenamento isolado | Implementado e testado | SQLite por plugin; o host gere caminho/backup. Sem partilha entre plugins. |
| Migrações | Implementadas e testadas | Migrações Python sequenciais, transacionais, no `PRAGMA user_version` privado da SQLite do plugin. |
| Backup consistente | Implementado no provider host e testado | Online Backup SQLite; manter destino privado e fora do Git. Ainda requer procedimento de release para copiar manifestos/hashes. |
| Diretório de contas | Implementado nesta branch e testado sinteticamente | Superadmin lista metadados mínimos com `admin:accounts:view`; cliente só resolve o contexto selecionado e revalida permissão/associação. Sem enumeração para plugin. |
| Tarefas periódicas | Implementado nesta branch; integração operacional pendente | Manifesto `periodic_tasks`; handler registado em `context.register_periodic_task`. O worker corre separado do Gunicorn e usa filho Linux com timeout. Falta instalar e validar a unidade worker no CT 47000 antes de declarar execução DEV operacional. |
| Eventos | Outbox de publicação da infraestrutura base; integração de worker documentada abaixo | `context.events.publish(...)` deriva o âmbito da sessão. `publish_from_worker` só fica disponível no processo worker e exige conta e associação de serviço ativa. |
| Notificações | Implementadas e publicadas no standalone DEV como `atlas-notification-dispatcher-00eeb25` | Política tipada `notification_events`, resolução de destinatários/grants, inbox, preferências, mutes, retries, heartbeat do worker e mailer Core. Email desativado por omissão. Push ainda futuro. Consulte o [registo da release](releases/atlas-notification-dispatcher-00eeb25.md). |
| Relações entre plugins | Implementadas e publicadas no Resource Registry v1 | `relate` preserva ownership e exige conta/serviços ativos; a relação não concede leitura nem operação no alvo. |
| DNS público | `core.dns_resolver` publicado no standalone DEV `atlas-core-maily-service-catalog-4bf5107` | Capacidade opcional allowlisted; consulta apenas MX/TXT/CNAME com timeout e limites. A interpretação de erros sanitizados pertence ao plugin consumidor. Consulte [DNS Resolver Port v1](DNS_RESOLVER_PORT_V1.md). |
| Autorização administrativa de recurso | Contrato integrado/publicado em release Core identificada; evolução SQL posterior reportada | `core.resource_authorization` emite autorização limitada à sessão Superadmin, conta, serviço, tipo/recurso, operação e permissões. A seleção de conta não basta. Cada consumidor ainda exige distribuição/port aprovada e política Gateway. Confirme release e allowlist. Consulte [Admin Resource Authorization v1](ADMIN_RESOURCE_AUTHORIZATION_V1.md). |

Não anuncies como operacionais integrações cujo código esteja apenas nesta branch. O Resource Registry e o Notification Dispatcher têm releases DEV identificadas nas respetivas linhas.

## Armazenamento

O host injeta `core.plugin_storage` apenas às distribuições aprovadas. O PluginManager vincula a store ao ID estável do plugin. Cada plugin recebe só `context.services.plugin_ports["core.plugin_storage"]` (ou o alias publicado pelo SDK), com `connect()`, `transaction()` e `migrate()`.

```python
def migration_1(db):
    db.execute("CREATE TABLE IF NOT EXISTS monitor_state (id TEXT PRIMARY KEY, status TEXT NOT NULL)")

store = context.services.plugin_ports["core.plugin_storage"]
store.migrate({1: migration_1})
```

As migrações não podem fazer `commit()` nem usar outra ligação. O host serializa versões e aborta com rollback se a sequência tiver lacunas. A SQLite não é o Resource Registry: guarde aqui o estado operacional do próprio plugin e publique apenas referências/metadados allowlisted no Registry.

## Diretório de contas

Use apenas `context.services.plugin_ports["core.account_directory"]`:

- `list_active()` é exclusivo de Superadmin autenticado com `admin:accounts:view` e devolve `{id,name}`.
- `selected(permission="plugin:capability")` devolve apenas o contexto selecionado após revalidar a autorização.
- `resolve(account_id, permission=...)` nunca enumera. Clientes só resolvem a conta selecionada; Superadmin passa pelo resolver administrativo do host.
- A revogação/remoção da associação impede chamadas seguintes.

Não persistas cópias da identidade, membership ou catálogo de contas no plugin.

## Tarefas periódicas — extensão candidata v1

O manifesto pode declarar:

```json
{"periodic_tasks":[{"id":"check","interval_seconds":60,"timeout_seconds":30}]}
```

Intervalo permitido: 10–86.400 segundos; timeout: 1–3.600 segundos e nunca acima do intervalo. O plugin deve registar exatamente os IDs declarados durante `register(context)`:

```python
context.register_periodic_task("check", self.check_once)
```

O worker dedicado lê o catálogo aprovado, reconcilia SQLite de estado, usa claim atómico e executa uma tarefa de cada vez. Uma execução que excede o intervalo não se sobrepõe nem gera uma fila de catch-up; ticks perdidos são ignorados. Falhas usam backoff limitado a um intervalo; handlers não podem escrever credenciais em exceções/logs. O processo filho Linux é terminado no timeout. O processo Web não executa ciclos de scheduler.

**Não use ainda no CT DEV**: falta publicar a unidade systemd do worker e validar timeout real, recuperação e lifecycle nessa instância. A implementação desta branch não é autorização para um plugin começar a executar tarefas periódicas no host.

## Eventos e outbox — extensão candidata v1

Declare IDs em `events` e publique apenas no contexto de uma operação autenticada:

```python
event_id = context.events.publish(
    "domain_watcher.incident.opened",
    idempotency_key=f"incident:{incident_id}:opened:{revision}",
    permission="domains:monitor",
    payload={"resource_id": resource_id, "revision": revision},
)
```

No publisher de sessão, o Core deriva a conta da sessão, revalida permissão e conta ativa, limita o JSON a 16 KiB, rejeita nomes de campos de credenciais e grava de forma idempotente numa outbox privada. A vista não aceita account ID nem destinatário fornecido pelo plugin. Eventos em `events` sem política `notification_events` continuam dados de outbox, sem rendering ou email.

Para notificações, consulte [Notification Dispatcher v1.0](NOTIFICATION_DISPATCHER_V1.md). O manifesto declara a permissão dos destinatários, chave de serviço ativa, severidade, título PT/EN, campos escalares permitidos, canais e campos genéricos de supressão/recurso. O publisher aceita apenas eventos declarados; o dispatcher revalida plugin, serviço, membership e grants atuais antes da inbox e do envio. `email_templates` continua sem renderer comum.

Em tarefas periódicas, `context.events.emit(...)` usa o publisher host-owned do worker, disponível apenas na composição worker. O plugin inclui `account_id`; o Core resolve a associação através do `service_key` da política de notificação declarada e valida que essa associação está ativa para o plugin e a conta. Um `service_id` concreto pode continuar a ser fornecido por compatibilidade e é validado pelo host. A resolução falha fechada se não existir uma única associação ativa. O Core não consulta dados operacionais privados do plugin. Uma tarefa não deve inventar uma conta: deve derivar a referência dos próprios dados e revalidar a propriedade antes de emitir.

SMTP usa o mailer comum do Core com TLS validado e remetente oficial. O email global e a preferência do destinatário ficam desligados por omissão. O estado `accepted` significa aceite SMTP; perda de ligação após início da submissão resulta em `uncertain` e não é reenviada automaticamente. SMTP não oferece exatamente-uma-entrega. Push e registo de dispositivos continuam não implementados. Verifique o estado DEV e o serviço worker antes de depender destas capacidades.

## Relações entre autoridades

O Resource Registry v1 já suporta, por exemplo, `domain → hosting`, desde que a relação seja declarada pelo fornecedor, pertença à mesma conta e ambos os serviços estejam ativos. O plugin consumidor precisa de scope aprovado para descobrir o recurso relacionado. A relação não transfere propriedade nem concede leitura por si só. Ver [Resource Registry](PLUGIN_RESOURCE_DISCOVERY.md).

## Rollout e testes

1. Fixe contrato/commit de referência e confirme que o Core DEV o suporta.
2. Construa a wheel fora do repositório e faça aprovação do catálogo host.
3. Migre apenas a SQLite privada do plugin; nunca a base Core.
4. Faça backup consistente das bases Core e `plugin-data/<plugin>/plugin.sqlite3` antes de publicar.
5. Valide isolamento por conta, revogação, lifecycle e recuperação/retry com fixtures sintéticas.
6. Só declare scheduler ou notificações operacionais depois da unidade/dispatcher real passar validação HTTP e serviço no CT.

Os testes de referência desta branch são `tests/test_plugin_storage.py`, `tests/test_core_account_directory.py`, `tests/test_core_plugin_scheduler.py`, `tests/test_core_plugin_events.py` e `tests/test_core_resource_registry.py`.
