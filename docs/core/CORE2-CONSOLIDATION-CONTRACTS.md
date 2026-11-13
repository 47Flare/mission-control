# Core 2.0 — contratos de consolidação (rascunho versionado)

Este documento fixa a direção de compatibilidade para as fases seguintes. É um contrato proposto para implementação nesta branch, não uma promessa de que todas as APIs já existam. Não altera a semântica do Plugin Contract v1.0/API 1.1.0.

## Decisão e autorização

Uma decisão Core é calculada por:

`authenticated identity + active membership + active account rights + explicit user capability grant + resource ownership + plugin applied state + explicit deny + current delegation`.

O resultado é deny se qualquer elemento obrigatório faltar. `deny` explícito prevalece. `allow` de conta nunca cria grant individual. Um manifesto anuncia permissões e requisitos; não atribui acesso. Os recursos vêm de um `ResourceResolver` do Core ou adaptador aprovado; IDs do browser são apenas seletores não confiáveis. Operações externas repetem autorização e resolução de ownership no instante da escrita.

Interface de domínio proposta:

```python
decision = authorization.authorize(AuthorizationRequest(
    identity=current_identity,
    permission="domains.dns.manage",
    client=active_account_context,
    resource_id=resource_id,
))
```

Capacidades genéricas são namespaced pelo plugin (`<plugin>:<capability>` ou equivalente declarado no manifesto) e aceitam ações distintas; o atalho UI read/manage/custom não altera a decisão backend. Capacidades Core reservadas continuam host-only.

## Configuração

Cada definição contém: `key`, `type`, `scope`, `required`, `default` (quando não secreto), `constraints`, `secret`, `reference_type`, `schema_version`, `label` e texto de ajuda PT/EN. Tipos permitidos: texto, inteiro/número decimal, booleano, enum, URL, hostname, porta, secret reference, resource reference e external-service reference. Validar no Core e pelo plugin; rejeitar chaves/desconhecidos, escopo incorreto e valores fora dos limites.

Âmbitos isolados: Core global; plugin global; plugin + conta; plugin + utilizador. Não existe fallback implícito entre scopes. A resolução efetiva deve devolver origem e revisão, sem valor secreto. Update usa revisão esperada e transação; cada alteração gera auditoria sanitizada.

Manifestos atuais com `configuration: ["key"]` continuam válidos e significam apenas descoberta de chaves sem schema tipado. A forma nova será declarada com `configuration_schema_version` e objetos de campo; loader rejeita schema incompatível sem impedir que o plugin ausente seja ignorado.

## Secret Store

O Core gera uma referência aleatória opaca sem semântica para o cliente. O ciphertext usa AEAD; os metadados autenticados incluem plugin, scope, key id e versão. A chave mestra vem de um ficheiro fora da SQLite, modo restrito e identidade de serviço; a chave nunca vai para backups da base, configuração web, logs ou pacote do plugin.

O host entrega ao plugin uma capability de namespace imutável limitada a plugin e scopes autorizados. O browser só recebe `configured`, referência mascarada não reutilizável e versão; nunca recebe valor ou ciphertext. Substituição cria nova versão atomicamente e revoga a anterior; rotação de chave re-encripta offline com checkpoint, backup validado e sem fallback silencioso. Desativar/remove revoga referências de uso sem apagar automaticamente o material histórico; reinstalar não restaura capacidades. Retenção/eliminação definitiva fica explícita por política e auditada sem valor.

## Serviços externos

`ExternalServiceRef` associa id, tipo, conta proprietária, plugin responsável, estado, hostname/porta/protocolo validados e `credential_ref`; não contém password. Apenas um administrador Core pode associar endpoint a uma conta. Plugin pede operação por adapter aprovado e recebe resultado limitado/sanitizado. Política de rede deve negar loopback, link-local, metadata cloud, ranges privados não aprovados e redirecionamentos para destino diferente; resolução DNS e destino final são revalidados para mitigar rebinding. Allowlist de egress explícita por adapter; nenhuma chamada ao endpoint ocorre ao editar/visualizar formulário.

## Email e templates

`CoreMail.send(message, idempotency_key)` recebe recipient validado, remetente lógico autorizado, template/resolução ou conteúdo, locale e headers permitidos. Retorna `accepted`, `failed`, `uncertain`; estado aceito SMTP não significa entrega. A implementação concreta de SMTP e seus segredos são adapter/config do Core, não Maily nem Ticker. O adapter atual aceita `SMTPTransportConfig` validado (`host`, porta, `ssl`/`starttls`, utilizador, remetente e URL pública) e mantém o endpoint Stalwart existente como fallback. O host pode registar explicitamente `core_mail_settings_schema()`; a composição standalone consome esses campos e resolve `mail.smtp_password` por `CoreSettingsStore.resolve_secret_for_host()` imediatamente antes de autenticar. Os snapshots administrativos devolvem somente `configured`; Superadmin pode definir, rodar e revogar o segredo através de POST com CSRF, revalidação de autorização e transação comum entre Secret Store/configuração/auditoria. O remetente configurado tem de pertencer a uma `SMTPSenderPolicy` host-owned, cujo default só permite `support@47flare.com`; setting algum pode alargar essa lista. Se o schema de mail for selecionado mas a configuração/chave estiver indisponível, o mailer fica dormente e não recua para password de ambiente. Settings não secretos são carregados no arranque; mudança requer composição/arranque seguinte. `core.mail_outbox` acrescenta uma primitiva explícita com envelope cifrado, chave host-injetada, deduplicação por produtor/chave, estados de submissão, tentativas/auditoria e porto de enqueue scoped. `create_core_app()` suporta composição opt-in das bindings host-owned para `CoreServices.plugin_ports`, validando que cada chave está allowlisted numa fonte confiável. O dispatch continua sem worker e desativado por omissão; nenhum host real compõe a outbox. Ainda faltam provisioning no standalone, política persistida de destinatários/egress e consumidores de plugins; SMTP real não foi validado. O serviço de email não está ligado à outbox automaticamente.

O renderer atual (`core.mail_templates`) usa versões imutáveis, locales PT/EN, subject e corpo de texto simples com variáveis declaradas; gera HTML escapado sem executar expressões. `CoreMailTemplateStore` oferece persistência SQLite explícita, CAS da versão ativa, restauro e auditoria. O host pode injetar o store no mailer e no standalone; startup apenas verifica o esquema e nunca o inicializa. O convite standalone usa o renderer. Ainda não existe UI Superadmin HTTP de edição/preview/restauro nem envio de teste; por isso não há HTML administrativo a sanitizar. O contrato-alvo continua a prever layout configurável, preview sem envio e envio de teste auditado e limitado a operador autorizado.

## Eventos

Envelope: `event_id` opaco, `event_type`, `schema_version`, `occurred_at`, `producer`, `account_id` opcional, `subject_ref`, `correlation_id`, `idempotency_key` e `payload` mínimo validado. Em Core Admin schema 9, cada entrada de `core_admin_audit` produz outbox na mesma transação por trigger; operações que não escrevam nessa auditoria não emitem automaticamente. A migration v8→v9 cria auditoria das subscriptions sem republicar eventos históricos. `CoreEventStore.scoped_publisher()` cria um publisher estreito que fixa produtor, namespace de tipos permitidos e conta; o host pode disponibilizá-lo pelo `CoreServices.plugin_ports` e allowlist de `PluginSource.port_keys`. O plugin importa apenas o protocolo `EventPublisher`, não o store. `PluginManifest.event_subscriptions` declara apenas os tipos pretendidos. `PluginRegistry.event_subscriptions_for_enabled()` projeta as declarações de fontes aprovadas ativas; `CoreEventStore.reconcile_subscriptions()` cruza-as com allowlist host-owned independente, audita transições e bloqueia pendentes removidos. A página Superadmin de subscriptions é montada só quando a composição injeta explicitamente Event Store e allowlist; revalida autorização e CSRF e nunca executa mutações em GET. Nem a projeção nem a composição arrancam workers ou aplicam subscriptions no startup. `CoreEventStore.dispatch_once()` entrega explicitamente após commit e revalida estado do plugin e autorização por callback host-owned; não arranca workers. O ledger `(plugin_id,event_id)` regista estado/tentativas e a entrega é at-least-once: consumers têm de deduplicar efeitos por `event_id`. Uma falha do processo depois do efeito e antes do acknowledgement pode repetir o callback. Desativar o plugin bloqueia entregas futuras, mas não desfaz um callback já em curso. Payloads são limitados e rejeitam nomes de campos sensíveis, inclusive aninhados; produtores continuam responsáveis por não colocar dados pessoais ou segredos sob nomes neutros. Ainda faltam retenção e replay. Sem broker externo ou worker nesta etapa.

## API versionada

Nova superfície REST, sem retirar as rotas HTML: prefixo `/api/v1`; esquemas OpenAPI versionados no repositório e testes contra as mesmas funções de domínio. Sessão/bearer é fornecido pelo Core; autorização usa exatamente as portas Core utilizadas pela UI. Recursos e writes exigem request id/idempotency key conforme operação, ETag/revision quando concorrente, CSRF quando autenticação via cookie e resposta de erro com código estável sem dados internos. Segredos não têm endpoint `GET value`.

Primeiro corte implementado: `GET /api/v1/core/accounts` e `GET /api/v1/core/accounts/{account_id}`, somente Superadmin; listagem com `limit` 1–100, `offset` não negativo, ordenação estável e leitura de itens/total no mesmo snapshot SQLite. Reutiliza a verificação `admin:core` da UI, devolve erros JSON estáveis e `Cache-Control: no-store`; ambas as rotas usam a mesma projeção allowlisted de id, nome, estado, estado administrativo e timestamps. O contrato OpenAPI 3.1 está em `docs/api/openapi-v1.yaml`. Não existem ainda endpoints REST de escrita nem outros domínios nesta versão.

## Lifecycle e dados

Instalar não ativa; ativar aplica somente na composição seguinte. Desativar remove rotas e revoga grants efetivos antes de marcar composição aplicada. Remover preserva dados por defeito, remove subscriptions/consumers e invalida referências para futuras chamadas; nenhuma migration ou configuração do plugin é executada por GET. Todos os stores têm owner, versão, retenção, backup e procedimento de compatibilidade definidos antes de qualquer migration DEV.

## Estado de entrega

Estado deste documento: contrato proposto da Fase 1. Contratos atuais v1 continuam os únicos estáveis até cada incremento correspondente ser implementado, testado, documentado e publicado.

Publicação por plugins: PluginManifest.event_types declara tipos no namespace do plugin, sem conceder acesso. A composição host-only pode injetar em CoreServices.plugin_ports um publisher global, apenas para plugin confiável, porta pertencente ao plugin e allowlist do host contida na declaração. O plugin não recebe Event Store nem dispatch. Eventos com account_id permanecem indisponíveis até o Core fornecer contexto autenticado derivado do pedido. A composição não publica eventos nem inicia workers.

Lifecycle de eventos: quando o host compõe vent_lifecycle_store no PluginLifecycleService, a remoção desativa e audita subscriptions e bloqueia entregas pendentes antes de enfileirar o uninstall. A integração é fail-closed se a revogação falhar, idempotente e não reativa subscriptions numa reinstalação. Como Event Store e journal de lifecycle podem estar em SQLite distintas, não há transação distribuída; falha entre revogação e enqueue conserva a revogação e exige repetição administrativa.
