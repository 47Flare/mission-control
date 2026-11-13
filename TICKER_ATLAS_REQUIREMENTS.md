# Ticker — requisitos para integração Atlas

**Estado:** proposta para revisão do Atlas; não altera o Core nem declara capacidades inexistentes como operacionais.
**Branch:** `agent/ticker`
**Commit inicial da auditoria:** `ab18f91d1bd9b422b5382c3a10b7b22f6defe9ae`; implementação atual continuada nos commits posteriores da mesma branch.
**Contrato consultado:** Core Plugin Contract v1.0 / API `1.1.0`, guia `PLUGIN_AGENT_START_HERE.md` na worktree `atlas-plugin-standalone`; referências estáveis `1d110fb47fc67bb8bc19a2bd4b46d3e18dd68e09` e SDK `8e464ff0d9d9ece0dce2c86c896c7f9f9f2aeee5`. A versão mais recente deste contrato aprovada pelo Atlas não pôde ser confirmada: o guia fixa estas referências e a worktree local consultada não estava sincronizada com uma revisão remota verificada. A branch do Ticker já existente foi preservada.

## Resumo da auditoria e estado

O checkout contém dois níveis que não devem ser confundidos:

- O módulo legado do Dashboard está em `support.py`, `email_manager.py` e nas rotas/templates antigas. Está acoplado à aplicação, identidade/sessão, SQLite e configuração do host. A lógica pode servir de referência, mas não pode ser importada como runtime do plugin.
- `ticker_gateway/` é o package independente em evolução. Inclui parser MIME limitado, modelos/serviços de gateway, portas tipadas, idempotência, fila/reconciliação, auditoria e fixtures de migrations sintéticas. A distribuição e o carregamento lazy têm validações laboratoriais documentadas.

| Classe | Componentes | Decisão |
|---|---|---|
| A — reutilizável diretamente | parser MIME limitado e sanitização textual; modelos e contratos independentes; algoritmo de chave de origem baseado em mailbox/UIDVALIDITY/UID; reserva/idempotência e estados explícitos de submissão; fixtures sintéticas de esquema e testes concorrentes | Manter dentro de `ticker_gateway`, rever com testes a cada adaptação; nenhum destes elementos constitui transporte real ou autorização. |
| B — reutilizável após adaptação | regras históricas de número público `47FL-…`, threading por `Message-ID`/`In-Reply-To`/`References`, deduplicação, cursores IMAP, triagem e reconciliação; lógica de tickets/mensagens/notas/estados em `support.py`; templates e interação no Dashboard | Recuperar regras e casos de teste, reimplementar contra portas do plugin e identidade/contexto fornecidos pelo Core. Validar transações, isolamento, mensagens públicas versus notas e autorização no momento da operação. |
| C — obsoleto/incompatível | inicialização Flask/BO, autenticação/sessão, autorização, configuração e segredos legacy; rotas ligadas diretamente ao Dashboard; SQL/tabelas partilhadas do módulo Support; execução automática não supervisionada | Não transportar para o plugin. Substituir por lifecycle/PluginContext e portas aprovadas pelo host. |

Na auditoria inicial G41, o package ainda não fornecia UI, store de tickets nem transportes. A continuação implementou domínio, UI, store SQLite plugin-owned, adapters IMAP/SMTP, outbox, triagem e templates. Estes componentes continuam validados apenas por testes sintéticos; não comprovam integração com o Dashboard ou transporte real.

## Lacunas genéricas do Core

### 1. Configuração declarativa validável e segredos

**Falta:** `configuration` é metadata de manifesto e `CoreConfig.for_plugin(name)` fornece um mapa namespaced de valores não secretos. Segredos são obtidos separadamente por `CoreServices.secrets.get_secret(name)`. O contrato consultado não define schema de campos, UI automática em Configurações → Plugins, defaults, validação/normalização, versionamento de schema ou associação declarativa de uma chave secreta a um campo. O exemplo `configuration: []` no guia é metadata declarativa, mas não especifica semântica nem garante gestão automática. Não se deve colocar passwords em `CoreConfig` ou no manifesto.

**Necessidade/comportamento esperado:** o Ticker precisa declarar host/porta/TLS/utilizador/pasta para IMAP e host/porta/TLS/utilizador/remetente para SMTP, opções funcionais e referências a passwords secretas. O Core apresenta e autoriza a edição, valida o schema, armazena segredos no serviço seguro, audita alterações sem valores e entrega ao Ticker apenas a configuração namespaced e segredos explicitamente concedidos. Segredos nunca aparecem em logs, respostas HTTP nem relatórios.

**Interface proposta:** extensão genérica versionada do manifesto para descriptors de configuração (`type`, `required`, `default`, `enum`/`constraints`, `secret_ref`, rótulos PT/EN); validador comum; UI gerada pelo Core; `CoreConfig.for_plugin()` validado e imutável; API de secrets com escopo por plugin/campo. O plugin também valida configurações antes de iniciar qualquer transporte e falha fechado.

**Exemplo ilustrativo (não é contrato v1 executável):**

```json
{
  "configuration": {
    "schema_version": 1,
    "fields": [
      {"key":"imap.host","type":"hostname","required":true},
      {"key":"imap.port","type":"integer","default":993,"minimum":1,"maximum":65535},
      {"key":"imap.tls","type":"enum","values":["implicit_tls","starttls"],"default":"implicit_tls"},
      {"key":"imap.password","type":"secret_ref","required":true},
      {"key":"smtp.password","type":"secret_ref","required":true},
      {"key":"email.inbound_enabled","type":"boolean","default":false},
      {"key":"email.outbound_enabled","type":"boolean","default":false},
      {"key":"tickets.prefix","type":"string","default":"47FL","pattern":"^[A-Z0-9-]{1,12}$"},
      {"key":"email.unknown_sender_policy","type":"enum","values":["triage","reject"],"default":"triage"}
    ]
  }
}
```

**Segurança/testes de aceitação:** campos secretos não são devolvidos em GET nem em erros; utilizador sem autorização não lê/edita; mudança é auditada sem valor; valor inválido impede guardar/iniciar; secret indisponível impede transporte; rotação/revogação torna-se efetiva sem cache permissiva. Testar PT/EN, defaults seguros e compatibilidade de schema.

### 2. Persistência isolada por plugin

**Falta:** `StoragePort` genérica não está disponível no contrato atual. O Core não deve armazenar conteúdo de tickets, e o Ticker não pode abrir ou alterar a SQLite interna do Core nem reutilizar tabelas de Support/Maily.

**Interface proposta:** porta genérica aprovada pelo host, isolada por plugin e com lifecycle/migrações versionadas, transações e locking/constraints duráveis; limites de tamanho/retensão e backup explícitos. Até aprovação, qualquer adapter SQLite do Ticker deve ser dedicado, configurado pelo host e sem acesso à base do Core; nunca ativar migrations de laboratório automaticamente.

**Segurança/testes:** negar caminhos/IDs de tenant fornecidos pelo browser; provar isolamento entre contas e plugins, transações atómicas, concorrência, restart, backup/restore e ausência/desativação do plugin sem perda de dados.

### 3. Integração universal de email e templates

**Falta:** `email_integrations` é metadata. Não existe serviço universal de envio/templates para plugins. O Ticker não deve depender de Maily ou APIs específicas do Stalwart.

**Interface proposta:** opcional `EmailTransportPort` genérica do host (ou adapter próprio IMAP/SMTP no Ticker quando os segredos forem entregues pelo mecanismo oficial), com capacidades e resultados explícitos: aceite, rejeitado, incerto; TLS com validação de certificados; destinatário/remetente canónico conforme política; limites e timeout. Templates podem ser recursos do próprio plugin até existir contrato genérico para templates.

**Segurança/testes:** nenhum envio em `initialize`; não enviar notas internas; aceitação SMTP não equivale a entrega; timeout após possível submissão fica incerto e não é repetido cegamente; TLS inválido falha; erros não revelam credenciais; testes com servidor/mock local apenas.

### 4. Execução de tarefas supervisionadas

**Falta:** o lifecycle v1 é síncrono e não define scheduler/worker supervisionado. O Ticker atual recusa intencionalmente `workers_enabled=True` e `WorkerRuntime.start()`; não iniciar threads/processos no Core.

**Interface proposta:** registo declarativo de tarefa com chave, intervalo/limites e handler do plugin; host controla start/stop, lease/concorrência, heartbeat, timeout, shutdown e estado. Entrega de trabalho fora do processo web é preferível; se o host executar no mesmo processo, deve ser supervisionado e limitado.

**Segurança/testes:** configuração desativada por defeito; apenas plugin ativo e autorizado agenda; dois workers não processam a mesma lease; restart retoma cursores; backoff em falhas; desligar plugin pára novas execuções; ausência do plugin não afeta health do Core.

## Declaração compatível hoje

O manifesto atual deve continuar conservador: declarar apenas metadata suportada e capacidades implementadas. `features`, `permissions`, `services`, `navigation`, `configuration`, `email_integrations` e `ai_actions` não ativam serviços por si. O Ticker não declarará worker operacional nem integração de email ativa até existir adapter testado.

```json
{
  "name": "ticker",
  "version": "1.3.0",
  "entrypoint": "ticker_gateway:create_plugin",
  "api_min": "1.1.0",
  "api_max": "1.1.0",
  "dependencies": [],
  "features": ["ticker.support"],
  "permissions": ["ticker:view", "ticker:create", "ticker:reply", "ticker:manage", "ticker:admin"],
  "services": [],
  "navigation": [{"key":"ticker.home","path":"/ticker","label":{"pt":"Suporte","en":"Support"},"permission":"ticker:view"}],
  "configuration": [],
  "email_integrations": [],
  "ai_actions": []
}
```

Este exemplo só deve ser publicado no manifesto quando as rotas/capacidades correspondentes estiverem implementadas e testadas; listar permissões não concede grants. A integração deve usar `PluginContext`, autorização Core reavaliada em cada pedido e CSRF central nos métodos mutáveis.

## Dependências para coordenação Atlas

Pedir ao Atlas decisão/contrato genérico para: (1) descriptors de configuração + UI + secrets scoped; (2) storage isolado com migrações; (3) serviço de email/templates ou política para adapters SMTP/IMAP do plugin; (4) execução supervisionada de tarefas. Fornecer teste mínimo de conformidade para cada capacidade antes de o Ticker depender dela. Até lá, desenvolvimento de domínio permanece independente com adapters/mocks; funcionalidades dependentes ficam claramente marcadas como simuladas ou bloqueadas.

## Atualização desta implementação

- O contrato v1 expõe `CoreServices.secrets` e `plugin_ports` aprovadas por `PluginSource.port_keys`, mas não define a porta plugin-owned de armazenamento nem migrations/lifecycle. O Ticker espera uma porta tipada `ticker.ticket_repository` com transações, migrações e persistência de outbox/triagem. Não se aceita caminho arbitrário nem se inicializa schema durante arranque.
- `configuration` ainda não tem schema de campos executável. IMAP/SMTP podem ser construídos a partir de config namespaced fornecida pelo host e passwords através de `get_secret('ticker.imap.password')` / `get_secret('ticker.smtp.password')`; sem esses valores, falham fechados. Não existe configuração editável/UI gerada até o Atlas definir o contrato declarativo.
- As rotas cliente são autorizadas com identidade e contexto de conta atual. A vista global do Superadmin necessita de resolver o contexto Core da conta de cada recurso; sem uma porta tipada aprovada `ticker.account_context(account_id)`, operações por conta falham fechadas. Não fabricar `ClientContext` a partir de IDs do browser ou da store.
- A configuração IMAP/SMTP está preparada para receber host/porta/TLS/utilizador namespaced e passwords apenas por `SecretProvider` em chaves fixas `ticker.imap.password` e `ticker.smtp.password`. O contrato necessita de schema declarativo versionado, UI Core, validação, grants por campo e rotação/revogação de segredo. O manifesto mantém `configuration: []` enquanto esse formato não estiver aprovado.
- A outbox, tentativas, leases, estados `pending/sending/accepted/rejected/uncertain/reconciled`, triagem e decisões têm de residir no repository plugin-owned. O Core/host precisa de aprovar o lifecycle que permite ao próprio operador chamar dispatch; retry automático e workers ficam desligados. Após crash em estado `sending`, o repository converte lease expirado em `uncertain`; nunca requeue automaticamente.
- O Core/host deve fornecer verificação atual do destinatário e identidade remetente por ticket/conta antes de criar outbox e imediatamente antes de submeter SMTP (`ticker.email_recipient_authorizer`). Sem esta decisão server-side, a submissão é recusada, mesmo que um Superadmin tenha acesso ao ticket.
- O plugin agora tem rotas próprias para tickets, mas a declaração de capacidades não cria grants. A composição e a política de grants precisam de permitir `ticker:view/create/reply/manage/admin`; o Core deve revalidar cada pedido e resolver contexto da conta. O worker continua desativado: falta o contrato de tarefas supervisionadas.
- As respostas públicas são gravadas numa outbox durável; a submissão SMTP só ocorre por dispatch explícito, após autorização atual do destinatário. Não há despacho automático, retry automático ou worker. A recuperação de submissões ambíguas exige reconciliação manual com evidência e nunca reenvia automaticamente.
- As novas funções ainda têm validação sintética local; não são integração validada no Plugin Manager do Core nem operação real de IMAP/SMTP.

## Trabalho independente já executado

- Domínio de tickets, store SQLite isolada com outbox/triagem/cursor, reservas e estados duráveis, templates de email, UI cliente/admin, UI de triagem/outbox, adapters IMAP/SMTP TLS e testes concorrentes/recuperação.
- Nenhum transporte real ou worker foi iniciado; configuração ausente mantém as capacidades inertes. O package não importa o Core internamente.
- A integração não pode montar a store na composição Core v1 até o host aprovar e injetar a porta tipada `ticker.ticket_repository`.

## Decisões Atlas solicitadas

1. Aprovar contrato para `ticket_repository` plugin-owned, lifecycle de schema/migrations/backup e transações que incluem ticket, origem inbound, triagem e outbox.
2. Aprovar resolver de contexto de conta para operações globais de Superadmin (consulta, triagem, dispatch e reconciliação), revalidado para cada recurso.
3. Aprovar schema declarativo versionado para IMAP/SMTP, UI de configurações e grants de acesso a secrets namespaced; segredos não entram em config normal.
4. Aprovar mecanismo de tarefas supervisionadas/leases para polling IMAP e despacho de outbox. O Ticker mantém workers automáticos desligados até então.
5. Definir como grants individuais do Core disponibilizam `ticker:view/create/reply/manage/admin` sem tratar a declaração no manifesto como concessão.
