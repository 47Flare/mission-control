# CONSOLIDATION 06 — importador, paridade e ownership

Data: 01-12-2026
Branch de trabalho: `feature/domain-watcher`
Base observada: `b6b8e3c`
Estado: preparação local; sem publicação, importação DEV, allowlist ou cutover.

## Alterações

- `domain_watcher.domain_importer`: plano determinístico com hash; importação apenas aditiva e sem sobrescrita; persistência transacional no adapter do plugin; desafios pendentes, referências de serviço/Registry/relação e secções históricas em blocos; readback com evidência tipada; retry idempotente; recuperação fail-closed; rollback reversível apenas quando o readback coincide e não há dependentes.
- `domain_watcher.domain_ownership_reader`: facade scoped por conta e serviço, exigindo contexto tipado emitido pelo host depois de autorização. A facade não autentica identidades e não é API SDK pública.
- `DomainOwnershipWriteGate`: marca de atividade durável bloqueia unfreeze durante a importação.
- Rotas administrativas de preparação (plan/approve/import/recover/rollback), protegidas pelo fluxo de autorização, Superadmin e CSRF do Core. Sem o port composto, respondem indisponível/conflito; não alteram Core nem Registry.
- Dashboard Domainer: pesquisa/filtros e classificação de domínio, mantendo shell oficial e permissões existentes.

## Limites de segurança e dados

Não importamos monitores, resultados, incidentes, preferências ou janelas de manutenção. O importador não muta Resource Registry; apenas preserva suas refs como sidecars. Nenhuma operação foi feita em contas/dados DEV. Um candidato que necessite revisão manual/crosswalk não pode ser aprovado. O plugin não oferece cutover e não remove legacy reads.

O V2 candidato do Core (`integration/domainer-consolidation-05` @ `15d03a6a26b28e36a8be786a5db0084b0af61b98`) é referência de desenvolvimento, não contrato publicado/aprovado. Antes de operar, o host deve allowlistar/compor a porta, garantir freeze/ACK, validar callback `verify_import` contra snapshot e watermarks, fornecer provider de leitura com contexto autorizado e controlar cutover/retirement. Ver [`domain-watcher-core-requirements.md`](domain-watcher-core-requirements.md) e [`domain-watcher-core-contract-proposal.md`](domain-watcher-core-contract-proposal.md).

## Testes locais

No worktree, sobre SQLite temporária e snapshots sintéticos: 91 testes focados passaram (1 ignorado); a suíte completa passou com 1.217 testes e 18 ignorados. Também passaram `py_compile` dos módulos alterados, validação JSON do manifesto e `git diff --check`.

Os testes cobrem plano limpo; persistência/readback após reabrir a store; retry idempotente; rollback; recusa de rollback após adulteração; deteção de import parcial; rollback transacional e recuperação após exceção durante escrita; bloqueio de unfreeze; preservação de domínio/monitor/resultado/incidente/preferências já existentes; revisão manual recusada; isolamento por conta/plugin e falha fechada sem autorização do host; filtros/UI e Dashboard Shell.

Não foi executado o cenário completo de inventários parcialmente sobrepostos com resolução explícita de conflitos, evidências adulteradas na fronteira do host, consulta da interface Core pós-cutover ou teste de compatibilidade completa com consumidores existentes. Isto não é integração ao Core nem prova operação DEV/cutover.

## Handoff ao owner Core/Atlas

1. Rever/publicar `core.domain_migration` V2 e allowlist scoped apenas ao plugin/distribuição ativa.
2. Executar callback de verificação do plugin no host e validar `DomainImportVerifierEvidence` contra manifesto host-owned, snapshot checksum e watermarks.
3. Definir revisão auditada de crosswalk/findings manuais e decisão separada de cutover.
4. Publicar porta para leitura de Domain Ownership que injete identidade/conta/serviço/permissões autorizadas; não aceitar contexto de request.
5. Testar a composição em DEV com snapshot sintético antes de qualquer janela de migração real.

## Critério de conclusão

Esta entrega é parcial face à missão: o importador/readback/facade estão implementados e cobertos localmente, mas revisão de conflitos/crosswalk, integração do callback/provider no host e fluxo de autorização/aprovação de cutover continuam necessários. O código aqui não transfere autoridade funcional nem autoriza importar inventário real.
