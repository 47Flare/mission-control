# DW-09B — correção do timeout e conclusão da validação

Data: 15-11-2026
Branch: `feature/domain-watcher`
Base: `b431bc82d98e13c11d54a50253c70aa4bdb34da4`
Candidata: `0.2.3` (a publicar pelo catálogo; rollback `0.2.1`)
SDK verificado: Core API 1.1.0 / Plugin Contract 1.0.0; worker composition `atlas-plugin-worker-composition-c5f0bfc`; notification dispatcher v1 (`feature/atlas-notification-dispatcher`, `8f471ef`).

**Atualização DW-10 (15-11-2026):** 0.2.4 foi instalada pelo fluxo aprovado; Current=Desired=Applied=Active, worker/scheduler ativos. A sequência real no endpoint controlado persistiu dois timeouts (~10 s), abriu um incidente e dois 200 recuperaram-no. A outbox do plugin contém um `incident.opened` e um `incident.recovered`; N01 mostra zero eventos recebidos e zero entregas. A composição não expõe `core.events` ao worker. O despacho permanece bloqueado pela allowlist oficial da capability; email continua desativado. Após a prova, o URL público `workers.dev` e os preview URLs do Worker foram desativados no Dashboard Cloudflare; o Worker foi mantido para reutilização controlada e não foi eliminado.

## Diagnóstico do timeout

A ausência do resultado não era causada por supressão na store. A cadeia tinha dois limites compostos: o transporte reiniciava o timeout para cada IP resolvido, podendo exceder o timeout configurado; e o runner oficial mata o callback periódico no seu `timeout_seconds=30`. A ronda serializava três controlos de conectividade, DNS e probes, pelo que o callback podia ultrapassar o limite do runner antes da persistência. O endpoint controlado resolve para mais do que um endereço e, numa chamada direta anterior, duas tentativas consumiram 4,156 s apesar do limite de 2 s.

Não foi observado um log host-side `task_timeout` correlacionado com o ciclo anterior; logo a atribuição específica ao kill do runner é inferência sustentada pelo limite rígido documentado, pelo tempo do callback e pela ausência de resultado, não um outcome explícito do journal. A detecção de timeout do endpoint foi confirmada na chamada direta. A versão ativa `0.2.1` não persistiu o resultado, portanto esse ciclo não conta como validação live bem-sucedida do plugin.

## Correção em 0.2.3

- Um deadline monotónico partilhado por resolução DNS, ligação/TLS, envio, cabeçalhos, corpo e todos os IPs; o timeout já não é multiplicado por endereço.
- A resolução A/AAAA/CNAME e fallback UDP/TCP partilham deadline e expiram com erro explícito.
- Falhas de transporte/adapter convertem-se em resultado `transport_error` ou timeout persistível, em vez de abortarem o ciclo.
- Os três controlos de observabilidade correm em paralelo, mantendo quorum/UNKNOWN sem alongar o período por serialização.
- A task do worker continua um único ciclo por vez; outros monitores recebem ciclo próprio, e as falhas do site não são confundidas com timeout do worker.
- Eventos enviados por `context.events` usam metadados requeridos pelo SDK atual (`account_id`, `service_id`) e a policy `in_app`; nunca se envia email. Erros de publicação mantêm o item no outbox do plugin para retry; a aceitação oficial é idempotente pela chave do incidente.

## Testes

Suíte completa local: **1.159 testes, 17 ignorados, 0 falhas** (15-11-2026; `FLAREBO_LAB=1`). Testes focados Domain Watcher: **59 passaram**. 20 testes oficiais do SDK atual (events, registry e scheduler) passaram. A wheel isolada 0.2.3 passou `pip check` e parsing de manifesto contra Core API 1.1.0; SHA-256 `87c6af4cd6146d9481aaaae672e2e20b624321ca0a2a0e74790dc69018fd3583`.

Teste real não destrutivo local contra `domain-watcher-dw09-test.47flare.workers.dev` e SQLite temporária, com transporte e DNS reais: 200→timeout→timeout→200→200. Observado HTTP 200 ONLINE (125 ms), dois `timeout` OFFLINE (~10.015 ms cada), incidente durável após a segunda falha, dois HTTP 200 persistidos e recuperação; outbox local persistiu exatamente `incident.opened` e `incident.recovered`, uma chave por transição. Isto confirma o motor/adapters e a persistência SQLite de teste, mas não substitui o ciclo no worker Atlas nem a aceitação/consulta no Core publisher.

## Validação ainda pendente no Atlas DEV

O histórico atualmente visível é da versão ativa 0.2.1 e contém 41 resultados anteriores; não há resultado de timeout. O Core atual oferece `context.events` / `core.events` por dispatcher v1, ao contrário dos snapshots SDK antigos; o manifesto 0.2.3 declara os quatro tipos de evento, canal `in_app`, sem email. O publisher tem idempotência, mas a integração/runtime ainda precisa de ser executada pela composição e confirmada na interface oficial. A conta sintética de cliente, revogação e permissões live também não foram exercitadas nesta ronda.

O upgrade de 0.2.3, sequência automática 200→timeout→timeout→incidente→200→200→recuperação, reinício do worker, outbox oficial e testes runtime de permissões continuam pendentes do catálogo/Plugin Manager autenticado. Não substituir ficheiros na instalação, não editar Core/store, não enviar email. O Worker temporário da Cloudflare deve permanecer disponível durante a validação e, terminado o teste, ser desativado/protegido de forma reversível sem apagar o recurso.

---

# DW-09 — validação operacional de incidentes e recuperação

Data: 15-11-2026 (UTC)
Ambiente: Atlas DEV (`core.47flare.com`, container 47000)
Plugin instalado durante a observação: `0.2.1`; candidata local: `0.2.2`
Branch: `feature/domain-watcher`

## Âmbito e segurança

Os testes de falha foram feitos contra um Worker temporário, criado especificamente para esta validação: `domain-watcher-dw09-test.47flare.workers.dev`. O worker devolve respostas fixas nos caminhos `/status/200`, `/status/404`, `/status/500` e `/status/503`, e espera 15 segundos em `/timeout`. Não foram alterados registos DNS, rotas da zona, sites de terceiros, servidores ou dados de clientes. O monitor sintético usa o domínio `example.com` e a conta administrativa de auditoria `acc_7258c0d64b0f4b2a8350322daff484cf`.

O worker do Atlas foi reiniciado através da unidade oficial `47flare-core-plugin-worker.service`, sem restart do Core ou de outros serviços. Não foram enviados emails.

## Evidência dos ciclos reais

Monitor de teste: `2ce31159b37649ac847a00551d7b5fe4`; intervalo 60 s; timeout configurado 10 s; sucesso aceite 200–399. O worker oficial registou execuções `plugin_task_finished` nos instantes abaixo. Os resultados lidos no histórico oficial do monitor foram:

| UTC | URL configurada | Resultado persistido | Efeito observado |
|---|---|---|---|
| 06:10:10–06:11:11 | `/status/200` | 200, ONLINE, 152/131 ms | Dois sucessos estabeleceram ONLINE |
| 06:12:12–06:15:16 | `/status/500` | 500, OFFLINE; ~108–147 ms | Incidente depois de falhas consecutivas; sem novos incidentes nas falhas seguintes |
| 06:15:10 | — | restart limpo do worker oficial | Incidente e histórico mantidos; processo voltou a executar |
| 06:16:17–06:17:18 | `/status/200` | 200, ONLINE; 134/112 ms | Recuperação após dois sucessos |
| 06:25:27–06:26:28 | `/status/404` | 404, OFFLINE após a segunda falha; 121/112 ms | 404 é falha para a política 200–399 e abriu novo incidente |
| 06:27:29–06:29:31 | `/status/200` | 200, ONLINE; 129/121/132 ms | Recuperação após dois sucessos |
| 06:42:11 | `/status/200` | 200, ONLINE, 130 ms | Probe após restart usado para recuperar o callback demorado |
| 06:43:11 | `/status/200` | `UNKNOWN`, `observer_unhealthy`, sem código/latência | Com apenas 1/3 controlos saudáveis, ambos os monitores ficaram UNKNOWN; nenhum incidente novo foi aberto |
| 06:44:12–06:46:14 | `/status/200` | três 200, ONLINE, 117–138 ms | Após repor 3/3 controlos, o segundo sucesso restaurou ONLINE |
| 06:47:17 | `/status/503` | 503, resultado de probe OFFLINE, 148 ms; estado agregado permaneceu ONLINE | Uma única falha não abriu incidente |
| 06:51:01–07:04:22 | `/status/200` | 14 resultados 200/ONLINE, 121–229 ms | Ciclos de 60–62 s contínuos após restart do worker |

O histórico oficial apresentou 41 resultados persistidos: 33 HTTP 200, quatro HTTP 500, dois HTTP 404, um HTTP 503 e um `UNKNOWN` (`observer_unhealthy`). O endpoint `/timeout` não gerou resultado, como detalhado abaixo.

O monitor original `https://example.com/` permaneceu ONLINE (200) durante a validação. O recurso de domínio continuou publicado no Resource Registry.

O histórico ativo 0.2.1 não expõe `incident_id`, resumo de incidente ou eventos/outbox. A transição persistida e a ausência de uma segunda abertura foram verificadas nas linhas públicas de resultados/Dashboard, mas os IDs/eventos live não foram lidos; não inferimos identificadores. A candidata 0.2.2 disponibiliza esse read model, porém não existe ação de upload/upgrade no Plugin Manager DEV que permita compô-la sem o catálogo/aprovação oficial. Os testes automatizados confirmam `domain_watcher.incident.opened`/`domain_watcher.incident.recovered`, chaves idempotentes `<incident_id>:opened`/`:recovered` e sobrevivência no outbox local ao reabrir a store. Esta evidência simulada não substitui a confirmação live dos eventos.

### Timeout

O endpoint controlado foi confirmado por `curl` executado no container Atlas: `/timeout` não devolveu bytes em 3 s (`curl: (28)`, HTTP 000), enquanto o handler espera 15 s. O timeout do monitor é 10 s. Quando o monitor foi encaminhado para `/timeout`, o histórico oficial não recebeu uma linha nova e o heartbeat ficou preso em `06:47:18`, embora o journal do worker registasse `plugin_task_finished` apenas em `06:48:53`. A seguir repôs-se `/status/200`, reiniciou-se apenas a unidade oficial do worker e foi observado novo resultado 200/ONLINE às `06:51:01`; `NRestarts=0` e serviço ativo. Isto demonstra que o worker/conjunto de tarefas continuou com demora superior ao intervalo, mas não prova que o resultado timeout foi persistido. O caso fica pendente e foi encaminhado ao Core para distinguir timeout/limite de duração do runner da execução do callback. A candidata local testa timeout nos adapters; não altera limites internos do worker.

### Observabilidade e outbox

Pelo formulário oficial Superadmin, A e B foram temporariamente apontados a hostnames reservados `.invalid`; C (Cloudflare health) manteve-se saudável. O ciclo `06:43:11` mostrou 1/3, gravou `UNKNOWN` com `observer_unhealthy` para ambos os monitores e não abriu incidente; depois repuseram-se as três URLs originais e os ciclos `06:44:12`/`06:45:13` restauraram ONLINE. As URLs originais foram confirmadas repostas. Não foi enviado email. A versão instalada não expõe detalhe/outbox no histórico; a candidata 0.2.2 expõe apenas itens ainda pendentes no outbox do plugin e isso não revela eventos já aceites pelo publisher/Core. A confirmação do event ID/persistência após aceitação pelo Core e entrega/ack fica pendente do dispatcher/contrato oficial.

## Alterações na candidata 0.2.2

- Eventos de abertura e recuperação incluem monitor, domínio, conta, recurso, instante, severidade e supressão; recuperação inclui abertura, recuperação e duração quando calculável.
- O estado retém o último incidente para a interface apresentar ID, abertura, recuperação e duração, além das transições.
- A rota oficial de histórico mantém resultados e acrescenta resumo do incidente e apenas os eventos de outbox ainda pendentes para esse monitor.
- Testes cobrem campos de evento, idempotência e persistência do incidente/outbox após reabrir a store.

Esta candidata não foi ainda instalada no DEV; logo a visualização de incidentes e `pending_outbox_events` da 0.2.2 não foi validada contra a interface ativa.

## Testes de código

Antes desta ronda, 47 testes focados `test_domain_watcher*.py` passaram. A suite completa aplicável com `FLAREBO_LAB=1` executou 1.153 testes, com 17 ignorados e zero falhas. Estes testes incluem adaptadores simulados e não substituem o resultado de timeout/observabilidade no Atlas.

## Limites e trabalho restante

1. Confirmar no histórico persistido a execução de `/timeout` e o `error=timeout`; a demora do callback e a ausência do resultado ficam por resolver entre o plugin e os limites de execução do runner.
2. Publicar a branch/wheel 0.2.2 pelo catálogo oficial, aplicar sem substituir ficheiros do Core, e validar os campos de incidente na página e no histórico JSON.
3. Consultar o outbox/event publisher apenas através de interfaces oficiais; sem dispatcher não se afirma entrega, nem se envia email.
4. Permissões entre principals de cliente e revogação não foram exercitadas com sessão sintética de cliente nesta ronda; a autorização é coberta por testes automatizados, mas a verificação live permanece pendente.

O serviço continua parcialmente validado; este documento não declara o Domain Watcher plenamente operacional enquanto os itens pendentes de integração/entrega aplicáveis não forem concluídos.
