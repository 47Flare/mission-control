# Domainer — CONSOLIDATION 02

## Evolução CONSOLIDATION 04

O adapter host-owned candidate, a verificação de snapshot, o writer freeze e o dry-run estão em [`domain-consolidation-04.md`](domain-consolidation-04.md). A integração continua não validada na composição Atlas: o port permanece candidate/não allowlisted; não houve snapshot DEV, import ou cutover.

**Estado:** preparação local em `feature/domain-watcher`; sem import de dados reais, sem alteração Core/Atlas e sem publicação DEV. O baseline de `domain-watcher` 0.2.6 ativo no DEV é o indicado na missão; não foi reconfirmado nesta preparação.

## 1. Estado atual

O package continua tecnicamente `domain-watcher` 0.2.6, com serviço `domain-watcher.domains`, permissões `domain-watcher:*`, recurso Registry `domain` e relação `domain-watcher.domain.hosted_on`. A store do plugin mantém o inventário `domains` e a associação `account_id`; `DomainService` executa associação, verificação TXT, arquivo e renomeação. O plugin gere também monitores, resultados, incidentes, histórico, preferências, manutenção, outbox e estado das referências Registry.

O Core tem um inventário independente de ownership. O contrato `core.domain_ownership` encontrado na branch `feature/mc-domain-ownership-01` é **read-only**, autorizado por plugin/conta, e não fornece um snapshot de migração completo. Domain Watcher não declara nem consome essa porta. Os dois inventários não devem receber escritas paralelas após cutover.

O Resource Registry continua um índice de referências e relações; não é inventário funcional de domínios. As relações existentes mantêm os mesmos IDs e semântica.

## 2. Modelo e alterações locais

Foi adicionado `Domain.domain_kind` com estes valores:

- `customer_associated` — domínio ligado a uma conta cliente;
- `platform_managed` — domínio administrado pela plataforma sem cliente associado;
- `external_monitor_only` — domínio externo cujo registo no plugin não prova propriedade nem dá permissão de configurar serviços;
- `legacy_unclassified` — dados legados que exigem classificação explícita.

O schema candidate avança de v1 para v2 adicionando a tabela lateral `domain_classifications`, sem reescrever a tabela `domains`, os IDs, os monitores nem as chaves de estado. A migração v2 classifica apenas linhas com `account_id` como `customer_associated`; linhas sem conta ficam `legacy_unclassified`, sem inferir propriedade/plataforma. Uma escrita explícita de Superadmin pode classificá-las noutra fase. A tabela original permanece compatível com a wheel 0.2.6, e a classificação ausente numa linha antiga é lida como `legacy_unclassified`.

O novo código grava alterações à classificação dentro da mesma transação da linha de domínio. A migration foi exercitada somente em SQLite temporária de teste; **não foi executada sobre `core.plugin_storage`, SQLite DEV, catálogo ou registos reais**.

### Preservação de identificadores e relações

- Domínios já existentes no Domain Watcher preservam o seu ID e `name`; monitores e históricos continuam a referir o mesmo `domain_id`/`monitor_id`.
- Para um domínio só no Core, o plano usa o resource crosswalk autorizado para recuperar o ID local quando existe; caso contrário propõe o ID opaco da origem se não colidir. Colisão, múltiplos crosswalks, conta divergente ou duplicado ficam em revisão manual.
- IDs de recursos Registry e a relação `domain-watcher.domain.hosted_on` não são recriados pelo reconciliador. O crosswalk e o estado atual têm de ser exportados/consultados por interfaces autorizadas.
- O Core Logs permanece a autoridade sobre auditoria Core. Eventos históricos não são copiados para uma base do plugin nem apagados como parte desta preparação.

## 3. Reconciliação e importação

`domain_watcher.consolidation` contém DTOs normalizados, protocolo `AuthorizedSnapshotSource`, comparação pura, plano de inserts seguros, protocolo de staging e gate fail-closed de cutover. Os DTOs são interfaces internas do Domainer, **não tipos do SDK nem endpoints Atlas**.

O dry-run exige snapshots completos de Core, plugin e Registry. Compara:

- Core-only, plugin-only e nomes presentes em ambos;
- associações coincidentes/divergentes e estados ativos, pendentes, expirados ou desligados;
- duplicados e nomes inválidos;
- recursos Registry ausentes, duplicados, revogados ou com conta incompatível;
- service links e relações `domain-watcher.domain.hosted_on` sem correspondência;
- monitores órfãos e desafios pendentes.

`ReconciliationReport.safe_dict()` não inclui FQDNs, account IDs, source IDs, resource IDs, tokens ou hashes de token. Findings usam referências HMAC truncadas com chave aleatória por execução; a chave não deve ser persistida nem incluída em logs. A chave permite correlação apenas dentro daquele relatório.

`build_import_plan()` cria apenas operações `insert_active` ou `insert_pending_preserve_challenge`. Não planeia update, overwrite ou transferência. Conflitos e estados `expired`/`unlinked` bloqueiam ou ficam para revisão manual. O mesmo snapshot/chave produz `plan_ref` determinístico, para retries idempotentes.

`stage_import_plan()` requer staging adapter explicitamente injetado, recusa qualquer plano com revisão manual pendente e só grava na área de staging do plugin; não escreve no inventário ativo. `rollback_staged_plan()` remove apenas esse lote ainda não aplicado. Não existe implementação de staging persistente plugada ao runtime nem executor de cutover nesta missão. A reconciliação de dados reais depende do export aprovado do Atlas.

Formato sanitizado do relatório:

```json
{
  "snapshot_complete": true,
  "counts": {
    "core_only": 0,
    "plugin_only": 0,
    "association_conflicts": 0,
    "registry_missing": 0,
    "orphan_monitors": 0
  },
  "findings": [
    {"code": "state_conflict", "subject_ref": "<hmac-por-execução>", "severity": "review"}
  ]
}
```

O exemplo não representa dados ou contagens do DEV.

## 4. Desafios DNS e verificação

Os desafios atuais do Domain Watcher continuam a usar `_47flare-verification.<fqdn>`, formato TXT `47flare-verification=<token>`, TTL de uma hora e hash SHA-256 persistido. O Core candidate usa `_47flare-verify.<fqdn>`, TXT igual ao token, validade de 24 horas, falhas limitadas e token de uso único.

O DomainService foi adaptado para ler ambos os formatos, preservando `record_name`, prefixo/formato, hash, validade, falhas e limite de tentativas quando fornecidos no estado do desafio. Um desafio Core importado é testado sem copiar token plaintext; o token/hash é apagado do estado após conclusão/expiração. Desafios atuais legados sem campos de formato mantêm o comportamento original.

Este suporte permite completar um desafio Core pendente **depois de importação autorizada**, mas não realiza essa importação. O export do Core deve fornecer apenas hash de verificação, convention/version, TXT record name/value format, conta, estado, instante de expiração e tentativas; nunca o token plaintext. Desafios antigos permanecem com o record name, prefixo, contagem de falhas e prazo originais até conclusão/expiração. Novos desafios após cutover usam exclusivamente o mecanismo Domainer.

## 5. Contrato de exportação necessário do Atlas

O `DomainOwnershipView.list_domains()` atualmente é uma leitura autenticada por conta, limitada a 100 por chamada e sem cursor de snapshot. Não serve, sozinho, para exportar o inventário global, todos os estados, desafios pendentes e referências/auditoria necessárias. O Domainer não lê `domain-ownership.sqlite3` nem as tabelas privadas do Core.

O Atlas deve disponibilizar um export administrativo host-owned, autenticado e auditado, com:

1. `schema_version`, `snapshot_id`, instante/higher-water mark e paginação estável; indicação explícita `complete`, contagem total e checksum/manifesto do artefacto.
2. Todas as entradas `active`, `pending_verification`, `expired`, `unlinked`, incluindo associação de conta autorizada, método/instante de verificação, timestamps e estado.
3. Para desafios pendentes: hash/verifier, expiry, failures, máximo de tentativas, convenção/version do TXT. Não incluir token plaintext.
4. Service links com provider/plugin, service, resource ref/type/state e revisão/crosswalk necessário, sem metadata não necessária.
5. Referências auditáveis/higher-water mark para a auditoria existente no Core; preservar o histórico no Core Logs, não exportar corpos/atores/segredos para o plugin.
6. Uma garantia de snapshot consistente enquanto o inventário está congelado, ou watermark/transação que permita provar ausência de escritas concorrentes.

O contrato atual `core.domain_ownership` não faz export, não fornece todos esses campos e é read-only para consumidores. A nova capacidade deve ser proposta pelo owner Core, nunca simulada pelo Domainer lendo tabelas privadas.

## 6. Cutover e rollback

Cutover só pode ser planeado depois de:

1. O Atlas suspender as mutações Core e o Domainer suspender escritas, com estado/health visível e um operador responsável pelo lock.
2. Criar e verificar backups consistentes do export Core, plugin storage e snapshot Registry; fixar versões/checksums e snapshot IDs.
3. Executar dry-run completo; todos os conflitos de conta/estado/duplicados/relações devem ser revistos. Nunca transferir automaticamente entre contas.
4. Staging/import idempotente, validar preservação dos IDs, monitores, incidentes, resultados, preferências, outbox, challenges e refs antes de habilitar escritas.
5. Ativar escrita única no Domainer e desativar as mutações antigas de ownership Core; Core continua a autorizar contas/permissões/packages/entitlements e Registry.
6. Validar isolamento A/B, Superadmin sem impersonação, audit, CSRF, revogação e rollback ensaiado.

Rollback pré-cutover apaga somente staging e reativa o writer anterior; dados operacionais do Domain Watcher continuam preservados. Rollback pós-cutover exige congelar novamente ambos, restaurar snapshots coordenados e voltar a uma única autoridade de escrita. Nunca reabrir ambos writers em paralelo. Nesta missão, nenhum lock, backup, freeze, import ou rollback DEV foi executado.

## 7. Interface Domainer proposta

- Inventário principal responsivo, com pesquisa/filtros; Superadmin vê todos os domínios e cliente, cliente vê apenas a sua conta. Colunas: domínio, cliente quando admin, tipo, verificação, monitorização, notificações e ação Gerir.
- Detalhe por separadores: Visão geral, Monitorização, Notificações, Serviços associados, Histórico.
- Domínios `external_monitor_only` exibem aviso explícito de que monitorização não prova propriedade nem permite configurar DNS/hosting.
- Preferências podem silenciar notificações sem parar monitorização. Permissões e contexto de conta continuam verificados no backend; nada de impersonação.
- Laboratório/test endpoints ficam visivelmente separados do inventário operacional.

Não implementei esta reformulação de interface nem as integrações futuras (registrar, Cloudflare, VHost, SSL, Maily ou Accounting).

## 8. Testes locais desta preparação

Suite nova `tests/test_domain_consolidation_02.py`: reconciliação sanitizada, conflitos de associação, import apenas aditivo, IDs preservados pelo crosswalk, desafios Core pendentes, estados sem import automático, Registry missing/duplicate, monitor órfão, relação não acompanhada, snapshots incompletos, idempotência, staging/rollback e gate de cutover. Inclui migração v1→v2 sintética, mantendo insert compatível com o esquema antigo, e verificação TXT dos dois formatos com token plaintext ausente do estado após conclusão.

Validação local concluída em 2026-12-01: `tests/test_domain_consolidation_02.py` — 18 aprovados; suite completa `unittest discover -s tests -p 'test_*.py'` — 1.186 aprovados, 17 ignorados, sem falhas (198,397 s). `git diff --check` também passou. O ambiente emitiu avisos já existentes de ResourceWarning/serviços simulados indisponíveis; não impediram a suite. Os testes são sintéticos: não consultaram DNS real, contas, banco Core, Registry DEV nem domínios de clientes.

## 9. Bloqueios e próxima ação Atlas

- Export/snapshot completo e autorizado do Core ownership, com paginação e dados pendentes seguros.
- Freeze/lock coordenado dos dois writers e prova de snapshot consistente.
- Adapter de Registry export/crosswalk via APIs oficiais e staging persistente aprovado.
- Revisão do esquema v2 no lifecycle oficial de `core.plugin_storage`, incluindo upgrade/rollback em host de teste.
- UI Domainer e respetivas permissões/filtros ainda não implementadas.
- Zero validação runtime DEV executada nesta missão; não declarar consolidação nem operação única concluída.

### Pedido técnico ao Atlas

```text
Para DOMAINER CONSOLIDATION 02, disponibilizar um mecanismo host-owned, administrativo e auditado de export/snapshot completo do Core Domain Ownership para o owner autorizado do plugin domain-watcher. Não permitir acesso SQLite direto. O export tem de ser paginado por cursor estável/snapshot consistente e incluir schema version, snapshot ID, complete/count/checksum, domínios de todos os estados, associação por conta, timestamps, verificação, service links e crosswalks para recursos Registry. Para challenges pending, exportar somente hash/verifier e metadata suficiente para preservar record name/formato TXT original, expiry, falhas e limite; nunca token plaintext. Preservar Core Logs e expor referências/higher-water mark, sem copiar audit payloads para o plugin.

Definir um freeze/lock oficial e observável que impeça mutações Core e Domainer durante cutover, com release/rollback coordenados. Aprovar uma interface de snapshot Registry por context.resources/host adapter para detectar refs/relações missing/duplicate, sem leitura de DB de outros plugins. Confirmar que `core.plugin_storage.migrate` aplica a migration additive v2 de forma transacional e que a wheel rollback anterior ignora a tabela sidecar. Não desativar o Core ownership writer até import validado e novo writer Domainer confirmado. Não alterar DNS ou serviços de clientes.
```
