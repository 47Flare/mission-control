# Domainer — CONSOLIDATION 04

**Estado:** adapter, writer freeze e dry-run implementados localmente. Não foi ativada a allowlist host-owned, publicado um artefacto, criado snapshot DEV, importado dado ou executado cutover.

## Referências e compatibilidade

- Branch Domainer: `feature/domain-watcher`, base `6ea62e6197d2354ada117c5a3f7463f9cbb130b2`.
- Plugin Contract v1.0 / Core API 1.1.0; Resource Registry v1.
- Contrato de migração consultado: `feature/domainer-consolidation-03` @ `bc701160668416bc432389fc997435300296dceb`, `docs/core/DOMAIN_OWNERSHIP_MIGRATION_V1.md` e implementação `core/domain_migration.py` / `core/domain_ownership.py`.
- O contrato de migração é candidate local, não publicado/aprovado para DEV. A porta só chega ao plugin se o host aprovar `core.domain_migration` em `PluginSource.port_keys`. O Domainer não altera essa allowlist nem a declara no manifesto.

## Adapter Atlas V1

`domain_watcher.domain_migration_adapter.AtlasDomainMigrationAdapter` consome a porta in-process opcional `context.services.plugin_ports["core.domain_migration"]`. A ausência da porta não afeta o funcionamento normal do plugin; as rotas de migração devolvem indisponibilidade fechada. Não existe import de módulos Core, leitura SQLite Core/Registry ou endpoint HTTP privado no Domainer.

O adapter valida:

- schema version, snapshot ID, `operation_id` e estado `complete`;
- creation/expiry timezone-aware, validade entre 5 minutos e 7 dias, e expiração antes, durante e depois da leitura;
- os watermarks de eventos Core e auditoria Registry;
- exatamente as seis secções e manifests com contagem/checksum;
- cursores contíguos por ordinal, resposta/page scope, `next_cursor` e fim igual à contagem declarada;
- SHA-256 por secção e total com a codificação Core V1: JSON ASCII, `sort_keys=true`, separadores `(',', ':')`, newline por row; total em ordem fixa das secções, prefixando cada row com `section + NUL`.

O adapter rejeita page ausente/inconsistente, row não JSON canónico, contagem divergente, checksum adulterado, watermarks inválidos, snapshot futuro/expirado, operação diferente ou schemas incompatíveis. Não calcula checksum alternativo.

As secções `core_ownership_events` e `registry_audit` são mantidas integralmente em memória no objeto do snapshot. `core_service_links`, incluindo IDs e refs, também permanecem nos dados normalizados e originais. A resposta do dry-run expõe apenas contagens históricas; não replica eventos/atores para a store, outbox ou Core Logs do plugin. Os refs pseudonimizados do Core são preservados na cópia de leitura. Pending challenges já expirados ou no limite de tentativas são normalizados para `expired` e geram o finding `core_pending_challenge_expired`; nunca são planeados como prova pendente.

## Freeze local e ACK

`DomainOwnershipWriteGate` persiste estado em `plugin_state` (`domain-migration:writer-state`). O transaction `IMMEDIATE` da store é o lock entre writers: um freeze espera o writer corrente terminar, grava `frozen` e bloqueia novas mutações de ownership. O estado sobrevive a reinício. Um ACK `frozen` só é enviado depois do commit local. Se o ACK falhar, o writer fica bloqueado e o mesmo `operation_id` pode repetir o ACK.

Os métodos de escrita do `DomainService` usam o gate, incluindo associação, verificação TXT, tentativa/expiração de desafio, rename e archive. As rotas que também alteram referências/relações Registry são guardadas durante toda a operação: registo, edição, associação de conta, archive, relação Domain→Hosting e leitura antiga que revalida/publica o resource. O Core ainda tem de congelar o seu writer pela sua operação administrativa; o operador passa o ID retornado à rota Domainer.

Rotas Superadmin do plugin:

- `GET /domain-watcher/admin/migration/status`
- `POST /domain-watcher/admin/migration/freeze` — JSON `{ "operation_id": "dmo_…" }`
- `POST /domain-watcher/admin/migration/dry-run` — JSON `{ "operation_id": "dmo_…", "snapshot_id": "dms_…" }`
- `POST /domain-watcher/admin/migration/unfreeze` — mesma operação e confirmação `UNFREEZE_DOMAIN_WRITER`.

Todas usam a permission `domain-watcher:admin`; o handler exige role Superadmin e os POST ficam sob o CSRF do Core. A retoma reporta `unfrozen` ao Core antes de abrir o writer local. Se ocorrer falha ou restart nessa fase, o estado `unfreezing` continua a bloquear escritas e permite repetir ACK/retoma. Monitorização, resultados, incidentes e outbox usam o store normal, mas não o gate de ownership, e continuam a poder gravar durante o freeze.

O candidate Core não expõe ao plugin uma API para iniciar o freeze Core: esse passo permanece na UI/rota host-owned. A integração completa não foi validada em composição real, pois a allowlist permanece inativa.

## Dry-run e crosswalk

`POST .../dry-run` exige o mesmo `operation_id` congelado localmente e valida o snapshot Core pelo adapter. Captura rapidamente o estado local sob o lock e volta a verificar o freeze depois da paginação Core. O reporte inclui matches/conflitos sanitizados por HMAC, contagens de órfãos/desafios/refs, plano aditivo, contagens históricas e propostas de crosswalk apenas para domínio, conta e resource Registry únicos, ativos e da mesma conta. Propostas conservam IDs necessários à revisão e são devolvidas somente ao Superadmin.

O dry-run **não** chama `stage_crosswalk`, não grava no inventário ativo e não aplica plano. Nenhum conflito de associação é resolvido automaticamente. O estado de resposta é `planned_only_not_reported`; não existe caminho no dry-run que chame `report_parity` ou permita cutover.

O Registry snapshot é read-only e contém a foto produzida pelo Core; não é usado como base operacional. Alterações Registry por qualquer writer entre snapshot e futuro retirement fazem o Core candidate recusar a retirada pelo watermark global. Como Core e Registry vivem em SQLite separados, o candidate não prova um ponto atómico cross-database.

## Paridade: bloqueio enviado para revisão

No código candidate observado, `report_parity(operation_id, snapshot_id, checksum)` valida formato e operação/snapshot, mas não distingue paridade planeada de estado efetivo pós-import nem valida scope, contagens ou digest contra o inventário importado. `retire_legacy_read_source()` exige checksum não vazio associado ao snapshot, mas não prova que o checksum representa uma importação concluída. Por isso, o Domainer **não envia nenhuma attestation**, e o candidate não pode ser usado para retirement/cutover até a semântica ser revista.

A tentativa de comunicar esta incompatibilidade pela ferramenta de mensagem à thread Atlas foi rejeitada pelo auto-review: não foi reconhecida autorização explícita para comunicação externa. Não houve tentativa de contornar a rejeição. A revisão está registada aqui para handoff; aguarda-se autorização explícita do utilizador para a mensagem direta ou correção pelo Atlas.

## Compatibilidade após cutover e Maily

Domainer será a fonte funcional de ownership após cutover; Core mantém identidade, autorização, serviços, auditoria e façade. Maily consome hoje a capability read-only `core.domain_ownership`, que o candidate pode retirar. A proposta é o Core manter o mesmo contrato read-only como façade host-owned para os consumidores ativos, encaminhando a leitura para um serviço Domainer aprovado e account-scoped; não abrir DB do Domainer a Maily, não expor challenges, nem replicar um segundo writer. Deve preservar os filtros de links/serviços e authorization checks atuais. Testar Maily com o read-source antigo retirado, acesso por duas contas, revogação/serviço inativo e Domainer indisponível. Maily não foi alterado nesta missão.

## Testes locais

`tests/test_domain_migration_adapter.py` valida codificação/checksum, seis secções, paginação, tamper, expiração, desafio Core e dados Registry. A compatibilidade executa a implementação real do Core candidate numa instância SQLite temporária de teste e entrega o snapshot ao adapter Domainer; não lê DB Core/Registry de runtime. A mesma fixture sintética percorre geração Core → páginas Core → normalização Domainer.

`tests/test_domain_migration_plugin.py` valida rotas/permission mapping, bloqueio de escrita, worker durante freeze, dry-run sem paridade e funcionamento normal sem porta host. Os testes de writer gate cobrem drenagem concorrente, restart, retry ACK, interrupção de unfreeze e persistência de resultados/monitores. Não foram usados dados, contas, DNS, domínios ou endpoints reais.

Validação final focada: 81 testes executados, 80 passaram e 1 foi ignorado (composição/host opcional). A suíte completa aplicável executou 1.208 testes: passou, com 18 ignorados. Inclui os testes prévios de consolidação, adapter/gate, integração do plugin e watcher. `git diff --check` também passou. O teste de compatibilidade invoca a implementação real do Core candidate num diretório temporário; nenhuma instância DEV foi acessada.

## Pendências e handoff Atlas

1. Rever o contrato de paridade: distinguir plano/preview de attestation efetiva pós-import, definir o conjunto canónico coberto pelo checksum, vincular a import operation/snapshot/watermarks e tornar retirement fail-closed perante uma attestation apenas planeada.
2. Publicar/aprovar o port e incluir `core.domain_migration` na allowlist host-owned `PluginSource.port_keys` somente após revisão; o Domainer não altera catálogo privado.
3. Ensaiar a sequência no host candidato: freeze Core → freeze local/ACK → snapshot → dry-run → validação/admin review → ACK unfrozen → unfreeze Core. Esta missão só valida adaptações locais sintéticas.
4. Definir o façade compatível de `core.domain_ownership` para os consumidores, especialmente Maily, antes de retirar legacy reads.
5. Resolver o boundary do watermark Registry global e a janela de writers externos antes de cutover.
6. Import, backups runtime, retirement e cutover continuam fora desta missão e exigem operação posterior aprovada.
