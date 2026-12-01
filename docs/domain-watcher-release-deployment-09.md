# Domainer — Release & Deployment 09

**Atualização:** os bloqueios de contrato Core e resolução de crosswalk foram trabalhados localmente em [`domain-consolidation-10a.md`](domain-consolidation-10a.md). A release ativa, os gates de publicação e a ausência de cutover continuam a ser lidos do relatório 10A mais recente.

## Resultado em 1 de dezembro de 2026

**Estado:** promoção DEV retida por gates concretos. Não houve instalação, alteração de configuração host-owned, freeze, snapshot, migração ou cutover.

## Proveniência da candidata

- Plugin: `domain-watcher` (nome comercial Domainer).
- Versão: `0.2.7`.
- Código: `integration/domainer-consolidation-05` @ `71ac0197f07f8b0c25fc40f2f702c92791b1c145`.
- Evidência RC08: `86123486e44ac93a2d76064a181ca7a4898ba775`.
- Wheel candidata: `47flare_domain_watcher-0.2.7-py3-none-any.whl`, 74,642 bytes.
- SHA-256 da wheel candidata verificada: `eba450537b708ae4d7c047d5b5a91006c9e36f3ee9fff147f232e9671b7b277b` (`SHA256_OK`).
- Um build limpo do `git archive 71ac019...` pela pasta `domain_watcher/` produziu outra representação ZIP, SHA `33f063d18908000da2e629927f20fe9e5373f630e18f28bb9ea7ae17efb09b1e`; o comparador oficial confirmou `PAYLOAD_IDENTICAL members=27`. A diferença de SHA entre arquivos ZIP não altera o conteúdo aprovado do payload.

## Regressão global

| Execução | Testes | Falhas | Erros | Skips |
|---|---:|---:|---:|---:|
| Baseline ativa limpa `ee87785` | Incompleta | — | — | — |
| Candidata integrada atual | 1,804 | 59 | 23 | 27 |

A baseline foi extraída de `git archive ee87785` e iniciada com o mesmo Python, dependências e configuração de laboratório, mas não concluiu: a execução ficou sem progresso no log e foi interrompida. Portanto não há comparação válida de conjuntos de falhas/erros nem prova de não regressão global. A execução integral da candidata terminou com 1.804 testes, 59 falhas, 23 erros e 27 skips; a suite está vermelha e exige classificação antes de qualquer alegação de regressão global aprovada. Os testes focados abaixo passaram.

## Helper oficial `plugin-dev.ps1`

Foi implementada nesta branch a opção `-ProjectPath`, predefinida para `.`. A allowlist atual permite `domain-watcher` em `domain_watcher`; o restante permanece na raiz até aprovação explícita de outra entrada. O helper verifica caminhos absolutos/traversal, diretório permitido, contenção/reparse points, componentes da árvore Git, symlinks/submodules, `pyproject.toml`, versão/distribution metadata, manifesto Domainer, SHA e igualdade integral do payload antes de prosseguir para o fluxo normal do executor.

Validação local após merge: 138 testes selecionados passaram, 2 skips; testes do helper cobrem projeto raiz, subdiretório, caminhos inválidos, submodule/symlink Git e identidade de wheel. Um teste de symlink do filesystem foi ignorado porque a sessão Windows não permite criar symlink. `py_compile`, parse do PowerShell, `git diff --check`, `plugin-dev.ps1 verify` e build limpo do archive passaram. A wheel foi comparada byte a byte pelo payload. Esta alteração permanece apenas na branch local: o push de verificação ao GitHub falhou no Git Credential Manager (`NtCreateDirectoryObject 0xC0000022`), pelo que a origem remota não foi confirmada e não houve publicação do helper.

## Comparação com DEV e integração Core

Consulta oficial read-only `plugin-dev.ps1 status`:

- Core atual: `atlas-accounting-notifications-host-01-ee87785`.
- Core e worker: `active`.
- Health HTTPS: `200`.
- Nove plugins Desired=Applied=true; Domain Watcher `0.2.6`.

A branch candidata foi reconciliada localmente com a release ativa através do merge `30c2abf`, que integra `ee87785`; a worktree ficou limpa. O Core efetivamente ativo continua sem `core/domain_migration.py`, rotas de migração nem `invoke_domain_plugin_hook`; portanto não pode atualmente compor os callbacks de `core.domain_migration` ou `core.domain_ownership_provider`. O merge local não altera esse facto e não foi publicado.

Na candidata antiga, `PluginManager` limita os callbacks a `domain-watcher` e requer cada chave em `PluginSource.port_keys`. Os testes provam que as duas portas são independentes; manifesto do plugin não concede portas. Não existe nesta execução evidência de que as duas aprovações estejam aplicadas ao catálogo privado ativo. O guia oficial diz que são grants host-owned e que o instalador de wheels não altera `plugins.json`; falta identificar/usar um procedimento host-owned suportado para essa alteração. Não foram concedidas capacidades.

## Crosswalk e resolução

O código atual só prepara e coloca propostas em `pending_review`/`rejected`. `DomainImportManager.approve()` bloqueia `manual_review_count != 0` e bloqueia qualquer `crosswalk_proposal_ids`; não existe API de resolução administrativa. Os resultados concretos continuam:

| Caso sintético | Comportamento atual | Resultado |
|---|---|---|
| Associação idêntica | Proposta pode ficar `pending_review`; não há aprovação/resolução consumível pelo plano | Bloqueado |
| Conta divergente | `association_conflict_no_transfer` / rejeição do recurso de outra conta | Fail-closed, sem transferência |
| Recursos Registry duplicados/incompatíveis | Propostas ambíguas ou incompatíveis recusadas; não há seleção administrativa | Bloqueado |
| Relações de serviço divergentes | Validação do plano exige relações ativas coerentes; sem escolha/resolução explícita | Bloqueado |
| Domínio sem associação | `unassociated_manual_review` | Bloqueado |

Não implementei uma resolução parcial que permitisse ignorar registos ou transferir ownership. Para a resolução segura é preciso uma operação administrativa que persista decisões imutáveis ligadas a `operation_id`/snapshot, mantenha evidência da associação/serviço/Registry escolhidos, exija Superadmin+motivo e faça o plugin gerar um novo plano cuja validação Core confira as decisões. Conflitos entre contas precisam de transferência explicitamente aprovada e atualização coerente dos recursos/associações; não podem ser convertidos em simples exclusões. O agente Domainer foi contactado para alinhar o contrato; não há resposta/alteração integrada neste registo.

## Verificação visual e dry-run

O plugin 0.2.7 não está instalado; portanto não houve browser E2E, screenshots, validação PT/EN/tema/inventário/notificações nem dry-run DEV. Os testes locais sintéticos continuam válidos para o adapter, freeze e plano limpo, mas não testam os casos de conflito resolvidos, a composição de runtime ativa ou a UI publicada.

Não houve backup operacional porque nenhuma alteração ao DEV foi feita. Não há rollback necessário; o runtime manteve a release e composição acima. A wheel anterior `0.2.6` continua instalada e é a predecessor indicada para uma futura promoção.

## Gates ainda necessários

1. Integrar seletivamente a implementação de migração sobre `ee87785` e executar regressões em cima da baseline atual; manter os nove plugins e as alterações de notificações atuais.
2. Implementar/testar resolução administrativa explícita dos cinco casos antes de permitir aprovar plano; manter transferência não automática e bloqueio perante evidência inconsistente.
3. Identificar e executar o procedimento host-owned suportado para aprovar separadamente as duas portas à wheel 0.2.7 exata.
4. Publicar o helper reconciliado e verificar o commit remoto; depois executar preflight/backup/rollback pelo `plugin-dev.ps1` oficial.
5. Instalar 0.2.7, validar browser com recursos sintéticos e executar dry-run DEV coordenado; confirmar writers descongelados e Core legado ativo.

Até esses gates estarem satisfeitos, a instalação 0.2.7 e o dry-run DEV permanecem bloqueados. Importação real, alteração de authority e cutover não estão autorizados por esta missão.
