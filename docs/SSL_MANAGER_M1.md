# SSL Manager — M1: descoberta e proposta de arquitetura

**Estado:** M1 concluída; M2 concluída parcialmente no package independente `ssl_manager`.

## Base e contratos consultados

- Branch de trabalho: `feature/ssl-manager`, criada sobre a referência local `origin/feature/atlas-resource-registry` (HEAD local observado `b4f8953`). O `git fetch` falhou por indisponibilidade do helper GitHub Credential; verificar a referência remota antes de publicar.
- Plugin Contract `1.0` e Core API `1.1.0`.
- Resource Registry v1: extensão publicada no DEV segundo os documentos de entrada Atlas; scopes de leitura são aprovados pelo host.
- Releases DEV posteriores consultadas em `worktrees/atlas-service-entitlements` documentam `core.plugin_storage`, scheduler/worker e Notification Dispatcher ativos. A aprovação desta distribuição e das suas `port_keys`, políticas, contexto de worker e entitlement continua a cargo do host.
- Extensão `core.account_directory` e resolução administrativa de serviços está documentada como candidata, não publicada.
- `events` declarativo não fornece, por si só, consumo de eventos. Notification Dispatcher está publicado no DEV, mas a policy declarativa não aprova distribuição nem cria identidade/contexto de worker.

## Fronteiras propostas

1. Core mantém identidade, autorização, catálogo/associação de serviços, eventos genéricos e configuração de capacidades. Não conhece Caddy, Certbot ou ACME.
2. SSL Manager é autoridade do estado de certificados e diagnósticos. Guarda inventário e operações na sua store privada; não copia memberships nem serviços para uma base própria.
3. Servers Manager é a única fronteira futura para identificar servidor e executar operações autorizadas. O SSL Manager não abre SSH, não executa shell arbitrário e não lê diretamente configurações internas de outros plugins.
4. Domain Watcher/Core fornecem domínio e alterações DNS através de contrato explícito. Resource Registry pode representar referências/ relações, mas não substitui eventos nem é uma fila de trabalho.
5. Chaves privadas permanecem no gestor/servidor de origem; apenas metadados públicos de certificados podem atravessar a fronteira.

## Modelo de domínio inicial

- `Certificate`: identidade opaca, nomes cobertos, emissor, validade, fingerprint, gestor, estado de cadeia e timestamps de observação. Nunca contém chave privada nem caminho secreto.
- `CertificateObservation`: observação separada por origem (pública/CDN vs origem), com timestamp e evidência sanitizada.
- `DomainEligibility`: referência de domínio e estado (`awaiting_hosting`, `awaiting_diagnosis`, etc.); não implica propriedade de conta derivada de descoberta.
- `Operation`: emissão/renovação solicitada, chave de idempotência, estado, tentativas e diagnóstico final. Só executável por worker aprovado e servidor autorizado.
- `Diagnostic`: código estável, severidade, texto técnico e de cliente, evidência, expectativa conhecida, recomendação e retry automático. Distingue confirmado de inconclusivo.

Associação a conta/serviço só ocorre a partir de contexto e relação autorizados pelo Core; descoberta de certificados preexistentes não reclama ownership. Recursos não associados ficam órfãos/inventariados sem inferência de proprietário.

## Arquitetura extensível

`CertificateManagerAdapter` separa descoberta, estratégia de validação, pedido nativo de emissão/renovação, estado da renovação e verificação de aplicação. Primeiros adapters: Caddy e Certbot. Um `CertificateWorkflow` central aplica política, idempotência, locks, retry/backoff, transições e auditoria; `PublicTlsProbe` observa o endpoint sem inferir que CDN válida implica origem válida.

Os adapters devem aceitar apenas operações tipadas e argumentos allowlisted, nunca comandos ou caminhos fornecidos por pedido HTTP. Caddy mantém a renovação nativa e a API admin fica inacessível publicamente. Certbot mantém lineage/hooks existentes; conflito de dois gestores bloqueia operação automática até resolução explícita.

## Estados e diagnóstico

Estado operacional separado da severidade do alerta. Estados-base: `awaiting_hosting`, `awaiting_diagnosis`, `awaiting_dns`, `awaiting_validation`, `issuing`, `active`, `renewal_due`, `renewing`, `issuance_failed`, `renewal_failed`, `expired`, `invalid`, `not_applied`, `manager_unknown`, `management_conflict`, `monitoring_suspended`.

O diagnóstico só classifica como causa confirmada o que a evidência demonstra. Proxy/CDN é uma observação de topologia, não erro automático. Resolver para IP Cloudflare não é, por si, DNS incorreto. Expor separadamente HTTPS público, TLS CDN-origem quando observável e certificado instalado na origem.

## Dependências e decisões a fechar com Atlas

1. Reserva do ID e distribuição `ssl-manager` no catálogo confiável do host.
2. Não há feed/subscrição plugin a plugin. Até existir change feed, reconciliação periódica via Registry aprovado é a alternativa possível; não ler a store Domain Watcher.
3. Worker operacional no DEV, tarefas duráveis, locks/claims e recuperação/retry suportados.
4. Porta aprovada do Servers Manager para inventário e operações tipadas Caddy/Certbot, incluindo identidade/autorização por servidor e auditoria.
5. Relações/scope de leitura para domínio, hosting e server no Resource Registry; confirmação do plugin responsável por cada relação.
6. Contrato comum de alertas/notificações, destinatários, preferências e deduplicação. Não enviar notificações até existir dispatcher configurado.
7. Contratos de serviço/entitlements Managed, defaults e permissões para leitura, diagnóstico e mutação.
8. Laboratório, domínios de teste e instância Atlas DEV compatível autorizados. A missão proíbe alterações em produção e testes em certificados/clientes reais.

## Estado ponto a ponto

| Requisito | Estado nesta branch | Evidência/limite |
| --- | --- | --- |
| M1 arquitetura, contratos, IDs e responsabilidades | Parcial | Proposta de integração concreta; Atlas ainda não reservou ID nem reviu contratos. |
| Inventário sem ownership implícito e sem chaves privadas | Implementado localmente | Modelo/store de referência guarda metadados públicos e não persiste account/service/server IDs. Uma porta host-scoped ainda é necessária para inventário de conta. |
| Caddy | Parcial | Parser aceita snapshots oficiais `/config/` e reconhece `tls.automation.policies[].subjects` sem confundir route matchers com certificados geridos. No CT 47001, 38 nomes configurados foram comparados com 34 ficheiros públicos `.crt` do storage Caddy: 34 fingerprints distintos, todos dentro da janela de validade; 34 nomes têm certificado armazenado, 4 não têm correspondência, nenhum SAN atual tem múltiplos nomes/wildcard e nenhum certificado armazenado ficou sem correspondência na policy. Esta é uma leitura pontual do storage padrão, não uma enumeração de certificados inline/carregados de caminhos alternativos nem uma validação da cadeia de todos os 34. |
| Certbot | Parcial | Parser de metadata pública allowlisted. No CT 47001, `certbot.timer`/`certbot.service` estavam inativos e `pct exec ... -- certbot certificates` confirmou que o executável não existe; não foram lidos lineages, hooks ou logs. |
| DNS | Parcial | Provider read-only aprovado pode alimentar A/AAAA/CNAME/CAA/DNSSEC/CDN com validação de schema. Snapshot público pontual mostrou A no apex, CNAME de `core` para o apex, sem AAAA/CAA; Google DoH marcou AD=false apesar de DS observado. Isto requer confirmar a cadeia via provider oficial. Nenhum provider oficial está ligado ao plugin. |
| HTTPS público/CDN e origem | Parcial | Sonda pública e handshake read-only na origem CT 47001 foram observados separadamente para `47flare.com` e `core.47flare.com`; nos dois casos o fingerprint servido na origem coincidiu com o público e a validação TLS passou. Esta leitura pontual não é inventário Caddy nem substitui uma porta reutilizável aprovada do Servers Manager. TLS CDN-origem continua não observado. |
| Cloudflare/CDN | Parcial | Proxy não é automaticamente erro; resultado público é fonte separada. TLS CDN-origem não observável sem integração de servidor/CDN. |
| Estados, idempotência, lock, backoff e recuperação | Implementado como referência local | Máquina de estados, nomes normalizados antes de queue, lock SHA-256 por conjunto, retry/backoff e stale claim recovery; não conectada ao worker Atlas. |
| Monitorização e alertas | Parcial | Thresholds e dedupe são lógica local. M2.5 pede apenas reconciliação periódica read-only `monitor_inventory`; sem feed nem `core.events`/notificações nesta fase. Reader, storage, provider e composição continuam pendentes de aprovação. |
| Interface | Parcial | Inventário PT/EN filtrável/paginado e detalhe no shell nativo `client_base.html`; observações pública/origem permanecem distintas, mas o endpoint de origem ainda não está ligado. |
| Permissões e isolamento | Parcial | PluginManager real valida GET authorization e CSRF do Core; repository possui consultas account-scoped e testes A/B. Service Entitlements v1 é user/context-scoped, sem identidade worker para operação automática. |
| Segurança/SSRF/segredos | Parcial | FQDN/IDNA validados; destino só global, IP fixado contra rebinding, TLS normal, sem shell/SSH; falta host operation port e revisão Atlas. |
| MCP | Preparado por desenho | Lógica não depende da UI; não há servidor MCP ou ações de escrita. |
| M3 automática ao associar domínio | Bloqueado por integração | Sem feed de alterações de domínio/alojamento; requer reconciliação Registry ou novo feed. Falta contexto worker/entitlement e capability tipada do Servers Manager. |
| M4 renovação nativa/notificações | Parcial | Notification Dispatcher está publicado e a política do manifesto passa parser real; falta a composição host aprovar distribuição, service key e evento. Providers Caddy/Certbot operacionais continuam ausentes. |
| M5 publicação, defaults de planos, E2E | Pendente | Requer Atlas, laboratório/domínios autorizados, wheel aprovada e validação DEV. |

## Validação desta continuação

- 39 testes sintéticos e de composição passam com Core em `feature/atlas-service-entitlements`, Flask 2.2.5 e cryptography 50.0.2 instalados de wheelhouse local aprovada.
- Na versão validada à data, o parser real Atlas aceitou manifesto, permissions, 4 `notification_events` e a tarefa então declarada `monitor_expiry`; esses eventos pertencem à evolução M3. O manifesto M2.5 declara somente a tarefa `monitor_inventory`; as declarações M3 são mantidas como candidates no manifesto e não são emitidas nem autorizadas por omissão.
- Testes Core confirmam autorização da página, ausência de account ID autoritativo em query, CSRF na rota POST de prova, migração privada idempotente e ausência de storage/worker fail-closed.
- A wheel independente construiu offline com manifesto incluído; o artefacto final foi validado em instalação limpa, entry point e `pip check`.
- Nenhum servidor, domínio público, API Caddy/Certbot, DNS, cliente real, ambiente DEV ou serviço partilhado foi alterado.
- Branch dedicada `feature/ssl-manager`, baseada no snapshot local `origin/feature/atlas-resource-registry` em `b4f8953`; `git fetch` falhou por erro do GitHub Credential Helper.

## Continuação M2 — 2026-11-29

- O `git fetch origin feature/atlas-resource-registry` foi repetido; continua a falhar porque o helper `gh auth git-credential get` não inicia (`NtCreateDirectoryObject ... 0xC0000022`) e Git não consegue ler o username. A API GitHub read-only confirmou que o remoto `feature/atlas-resource-registry` continua em `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`, igual à base local; `feature/atlas-service-entitlements` remoto está em `eb3945ebff3de017758b44007bd53e619389c04e`, igual à worktree local. A branch remota `feature/ssl-manager` ainda não existe. Nenhum segredo foi consultado ou alterado; o trabalho local fica preservado.
- Em 30-11, `git fetch origin feature/atlas-resource-registry` voltou a falhar com o mesmo erro do helper GitHub Credential. O endpoint oficial read-only da branch confirmou novamente `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`, igual ao `origin/feature/atlas-resource-registry` local; não havia alteração para trazer. Não fiz push.
- Leitura read-only no CT 47001 pelo atalho documentado: Caddy `active`; Certbot timer/serviço `inactive`; Certbot não instalado (o comando `certbot certificates` não pôde iniciar porque não existe executável). Pela API admin local do Caddy, foi consultado `/config/`; o resultado foi sanitizado remotamente antes de regressar. Uma política TLS continha 38 nomes automatizados, incluindo `47flare.com` e `core.47flare.com`. Não se leu storage, ficheiros de configuração no disco, lineages Certbot ou chaves privadas.
- Sonda TLS pública validada e handshake TLS read-only no endereço de origem Caddy do CT 47001 foram comparados separadamente para `47flare.com` e `core.47flare.com`. Ambos apresentaram Let’s Encrypt, hostname correto, cadeia validada e o mesmo fingerprint público/origem (expiração observada em 22-02-2027 e 08-02-2027, respetivamente). São observações pontuais do certificado efetivamente servido, não identificação do lineage/gestor nem descoberta reutilizável via plugin; TLS CDN-origem não foi medido.
- Leitura dos relatórios locais do Atlas DEV confirmou releases de `core.plugin_storage`, composição scheduler/worker e Notification Dispatcher. O `core.service_entitlements` disponível está documentado como user-context scoped; não é, por si só, identidade de worker.
- Foi enviada coordenação aos threads Atlas, Servers Manager e Domainer. Servers Manager confirmou que não existe executor de ligações. Domainer confirmou `context.events.emit` para publicação de notificações, sem feed subscrevível; Registry oferece relação Domain→Hosting, não change feed. Atlas foi contactado para confirmar a composição/port keys compatíveis; resposta pendente.
- Adapter Caddy: `CaddyAdapter.discover_config` interpreta snapshots fornecidos pelo host, incluindo nomes em políticas de automação TLS; só marca renovação nativa quando o nome consta de `subjects`. Limita snapshots a 2 MiB, 100 000 nós e 64 níveis. Não faz chamadas de rede nem lê storage. A implementação de descoberta em runtime depende da capability Servers Manager.
- Interface (estado inicial, substituído pela composição M2.5): a proposta anterior usava `ssl_manager.read`; o código atual não tem essa port. Lista/detalhe revalidam `context.resources` com `ssl-manager:view` em cada pedido e filtram bindings privados por refs Domain/Hosting/Server atuais. Detach/transfer torna a observação inacessível. Provider real continua indisponível.
- DNS: `resolve_dns_snapshot_authorized` valida e limita evidência fornecida por uma porta host-approved para A/AAAA/CNAME/CAA/DNSSEC/CDN. Não adivinha CAA/DNSSEC; requer decisão efetiva do resolver. DNSSEC separa `secure`, `insecure`, `bogus`, `indeterminate` e `unsupported`; AD=false sem estado qualificado não gera falso erro. O default do sistema continua apenas em A/AAAA.
- DNS read-only: Google Public DNS DoH observou A no apex, CNAME de `core` para o apex e nenhuma resposta AAAA/CAA para ambos. DS foi observado para o apex, mas `AD=false` nas respostas A/DS; o relatório do laboratório regista isto como inconclusivo/anomalia a confirmar, sem propor alteração DNS. Headers HTTPS mostraram um hop Caddy e nenhum marcador evidente de CDN.
- Notification Dispatcher: helper de publicação via `context.events.emit` já usa a API Core tipada e falha fechado quando a porta está ausente. A tarefa não produz eventos até existir provider de descobertas/contexto autorizado.
- Laboratório: `docs/SSL_MANAGER_M2_LAB_SCENARIO.md` e teste sintético cobrem os oito passos. A emissão/servidor/edge são fakes; não é uma prova de ACME nem uma instalação.
- DNSSEC: o diagnóstico agora exige estado qualificado. `bogus` gera erro; `insecure` é informativo; `indeterminate`/`unsupported` não são tratados como falha. Um simples `AD=false` não gera alerta inválido.
- Wheel M2.4 reconstruída offline com `setuptools 84.2.1` / `wheel 0.48.0`: SHA-256 `0f6e2e943d9a7632e15dc9152c381523e45b77e1fb52428dcee6bc4efa1bfb6c`. Reinstalada numa venv isolada com Flask e cryptography da wheelhouse local; `pip check` e 53 testes contra o package instalado passaram.
- A leitura real read-only agora confirmou configuração Caddy automatizada e ausência de Certbot no CT consultado. Inventário persistente runtime Caddy/Certbot, provider DNS oficial, integração do worker/eventos, publicação/ativação no Atlas DEV e ensaio E2E real permanecem pendentes das capacidades/aprovações host-owned e de domínio dedicado de laboratório. A observação TLS da origem confirmou o certificado servido nos dois domínios, mas ainda não é uma integração runtime do SSL Manager.
- Continuação M2.5: commits locais `9fd687e` e `1caa4fb` preparam migration v2 para observações associadas a servidor, parser tipado das respostas propostas de inventário/handshake e isolamento contra sobrescrita ao partilhar gestor/certificado entre servidores. Testes cobrem SAN, wildcard, nomes configurados sem artefacto, validade/cadeia, scope, múltiplos certificados, mudança de fingerprint após renovação e transferência entre servidores. Não estabelecem ownership por hostname. A suite instalada em venv passa 64 testes e `pip check`; wheel SHA-256 atual `0e584205b836f4107ef718fae3ab12eb388136d8352ad5dd8a1f3b06cf0d2dbc`. Isto não é ativação Atlas nem integração operacional.
- Bloqueio contratual confirmado pelo Atlas: worker atual não tem leitor Registry com identidade de serviço account-scoped. A proposta `core.worker_resource_reader.v1` limita a tarefa `monitor_inventory` a associações ativas `ssl.hosting`, tipos/relações aprovados e leituras revalidadas; sem este contrato, a monitorização periódica M2.5 não pode executar com segurança. A proposta Servers Manager e a aprovação de storage/composição também continuam pendentes.
- Os testes da suite SSL devem ser invocados com `-s plugins/ssl_manager/tests`; correr discovery a partir da raiz Core acidentalmente seleciona a suite completa Atlas.

## Próximos passos sequenciais

1. Obter revisão Atlas e aprovação seletiva de `core.plugin_storage`, `core.worker_resource_reader` e scopes Registry para `monitor_inventory` na release DEV ativa; `core.events` está fora da M2.5.
2. Integrar reconciliação Domain→Hosting via Registry (até haver change feed), com identidade worker/entitlement account-scoped.
3. Integrar a capability read-only do Servers Manager para inventário Caddy/Certbot, lineage e configuração de renovação; a comparação pontual de TLS público/origem já foi feita, mas necessita de porta reutilizável e auditada.
4. Ligar a deteção DNS real A/AAAA/CNAME/CAA/DNSSEC/CDN ao provider oficial.
5. Aprovar integração no host e repetir o fluxo num domínio/servidor dedicados de laboratório com ACME staging real.
6. Manter alertas/notificações fora da M2.5; qualquer entrega futura exige revisão e aprovação próprias.
