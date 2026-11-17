# Atlas DEV — leituras administrativas do Resource Registry

## Release

- Release ativa no CT 47000: `atlas-resource-registry-admin-context-ffcb0ea`.
- Código: commit `ffcb0ea49b8d0181c890e02e7efb8ed2de97d1af`, branch `feature/atlas-resource-registry-admin-context`.
- Referência GitHub: a branch foi publicada sem force-push; o commit de código é `ffcb0ea`.
- Release anterior preservada: `atlas-maily-dns-resolver-de07302`.
- O artefacto foi construído com `git archive`; SHA-256 `39944e27303a7f764d7fffb16daee8da23592b416196ddc50e39be446f4d4f13`. O mesmo hash foi confirmado no node1 e no CT antes da extração.
- Diretório ativo: `/opt/47flare-core-standalone/current/app` → `/opt/47flare-core-standalone/releases/atlas-resource-registry-admin-context-ffcb0ea/app`.
- Core API continua `1.1.0`; Plugin Contract continua v1.0 e Resource Registry v1. A extensão aditiva está documentada como **Resource Registry v1 — Administrative Read Context v1**.
- Não houve migration SQLite, alteração do catálogo privado, grants, permissões, configuração externa ou código de plugins.

## Backup e rollback

Antes da ativação foi criada a cópia privada `/opt/47flare-core-standalone/private-backups/atlas-resource-registry-admin-context-ffcb0ea-20261117T174608Z`. Inclui 10 SQLite copiadas pela SQLite Online Backup API e quatro ficheiros de configuração privados. As 10 cópias passaram `integrity_check=ok`, com zero violações de foreign keys. Diretório `0700`, ficheiros `0600`; os dados e hashes individuais permanecem fora do Git. O hash do manifesto privado é `a62dd55bf05043fe87595ccb6305ef4e2418bdb2de14a3a7ff2ab00b422eb741`.

A release anterior permanece em disco e `/opt/47flare-core-standalone/current-rollback-atlas-resource-registry-admin-context-ffcb0ea` aponta para ela. Para rollback, como root no CT 47000:

```sh
ln -sfn /opt/47flare-core-standalone/releases/atlas-maily-dns-resolver-de07302 /opt/47flare-core-standalone/current-restore
mv -Tf /opt/47flare-core-standalone/current-restore /opt/47flare-core-standalone/current
systemctl restart 47flare-core-standalone.service
```

Não restaurar as bases: esta release não as altera.

## Alteração disponibilizada

`ResourceRegistryView.discover`, `get`, `related` e `discover_services` aceitam o argumento opcional `context`. Para Superadmin, o Core exige o `ClientContext` resolvido por `core.account_context`, verifica `admin:accounts:view` e revalida o contexto por leitura/recurso. Mantém scope de tipos e relações aprovado pelo host, provider e serviço ativos, estado atual do recurso, conta selecionada e audit. Sem contexto válido, falha fechadamente.

Clientes continuam ligados ao contexto da sessão e aos grants/denies normais; as chamadas antigas sem `context` mantêm a assinatura operacional. A extensão não adiciona escritas, listagem global ou acesso à SQLite. `core.service_entitlements.limits_for_service(..., context=...)` já aceita o mesmo contexto validado; o contrato de quotas não foi alterado.

## Validação

- `tests.test_core_resource_registry`, `tests.test_service_entitlements`, `tests.test_core_account_context`: **26 testes aprovados**.
- Compilação de `core/contracts.py` e `core/resource_registry.py`, `compileall` da release staged e `git diff --check`: aprovados.
- Suite completa em `FLAREBO_LAB=1`: 1.292 testes, 18 ignorados, 9 falhas e 7 erros. Os nomes concentram-se em testes de Maily/Email (`test_cross_module_transfer`, `test_email_manager`, `test_email_inventory_render`), fixtures do BO antigo (`test_c71_superadmin_form`, `test_c71b_browser_roundtrip`, `test_operational_dashboard`, `test_panel`), e fixture de versões em `test_plugin_source_catalog`. Estes módulos não foram alterados nesta release. `test_panel.Tests.test_navigation_is_consistent` passa isoladamente; na suite longa, os timestamps fixos da fixture expiram. A suite completa não fica declarada verde.
- Depois da ativação: processo `47flare-core-standalone.service` ativo a servir o diretório da nova release; `https://core.47flare.com/core/health` 200 e TLS verificado; `/dashboard/login` 200; `/dashboard/admin/plugins` 401 sem sessão.
- O estado persistido manteve sete linhas com Desired/Applied ativos. A configuração privada de catálogo contém cinco distribuições aprovadas; as linhas históricas de Maily e Ticker não estão nessa allowlist e mantiveram os estados/composition IDs anteriores. Não foram alteradas. O worker não foi reiniciado e encontrava-se `inactive` após a publicação.
- A entrada aprovada atual de SQL Manager tem `sql-manager.sql` e `core.service_entitlements`, mas ainda não inclui `core.account_context` nem `core.account_directory`, ambos pedidos no handoff 0.6.1. Por isso o contrato está publicado no host, mas o SQL Manager ainda não recebe essas portas até aprovação explícita da allowlist privada; esta release não alterou o catálogo.

## Integração do SQL Manager

Um plugin aprovado que usa `core.account_context` pode passar o objeto devolvido como `context=` às leituras documentadas em [`PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md`](../PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md). A permissão funcional tem de estar declarada pelo plugin e os tipos/relações têm de estar aprovados pelo host. A extensão apenas permite ler referências autorizadas; não executa operações SQL nem remove o HTTP 409 que o plugin usa quando a autorização/contexto não está disponível.
