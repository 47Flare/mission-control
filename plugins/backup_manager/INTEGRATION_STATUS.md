# Backup Manager 1.1.0 — integração Core modular

## Estado

O pacote deriva do Backup Manager 1.0.0 preservado em `feature/mc-backup-01` / `mc-backup-01`. Esta branch foi criada sobre `feature/mc-core-baseline-01` no HEAD `157bafc1b2aca22050ba12ab6b8b32db1697e901`, cuja ancestralidade inclui o commit `7e85f93c506d52548513c8f3a0a5f238759aa6c0`, correspondente à release ativa do DEV observada nesta missão. Não foi incorporada uma branch antiga por cima do DEV.

O pacote agora usa o contrato público: distribuição independente, entry point verificado `47flare.core.plugins`, manifesto canónico `backup-manager`, factory lazy, `PluginContext`, rotas através de `add_blueprint`, políticas Core por método, navegação PT/EN e lifecycle `register` / `initialize` / `shutdown`. Configuração declarativa limita tamanho, validade, concorrência e quantidade de artefactos. O host mantém identidade, autorização, CSRF, allowlist, composição e desativação. A interface não configura nem habilita o próprio plugin.

**Não está pronto para deploy DEV nem para a conclusão funcional do critério.** A composição host-owned DEV ainda não aprova a distribuição, e não existem contratos autorizados para exportação streaming de alojamento e dump SQL. A rota de cliente devolve indisponível (503 ao pedido) enquanto não existir a porta de backup ou de armazenamento privado requerida; não há fallback para filesystem, credenciais SQL ou adapters falsos dentro do plugin.

## Contratos existentes

- **Core Plugin Contract v1.0 / Core API 1.1.0**: factory/manifesto, loader verificado, lifecycle, navegação, autorização, CSRF e rotas declarativas.
- **Resource Registry v1**: referências typed/metadata allowlisted, ownership, relações e descobertas autorizadas; não é um data plane de conteúdos nem dá acesso às bases subjacentes.
- **Plugin storage**: `core.plugin_storage` dá SQLite privada por plugin com `connect`, `transaction`, `migrate`. Não oferece streaming de objetos temporários, quota de disco, download autenticado, expiração de objetos ou eliminação por handle. Esta distribuição não assume que tem esta port, nem a usa para simular uma object store.
- **Service entitlements / próprios serviços**: o código Core documenta resolução scoped de serviços e limites por serviço. A presença depende de allowlist host-owned; estes contratos não substituem exportação de dados.
- **Filer**: contrato atual de leitura de ficheiros individual, conteúdo base64 com limite de 5 MiB, não exportação em massa/streaming. As regras de caminho excluem `.sql`, `.zip`, backups e dados de credenciais.
- **SQL Manager / SQL-Eler**: operações de navegação SQL e leitura tabular; nenhum contrato autorizado de dump SQL foi encontrado. Não se usa credencial, shell, DB connection ou acesso a ficheiros SQLite/MariaDB.
- **Hosting / Servers Manager**: há inventário/metadata, mas não contrato de exportação streaming de alojamento no Core API 1.1.0 examinado.

## Interfaces host-owned em falta

1. `backup` (ou interfaces coesas em Hosting/Filer e SQL Manager), injetada apenas por `PluginSource.port_keys` do host:
   - `list_sites(scope) -> Sequence[SiteView]` e `get_site(scope, site_id) -> SiteView | None`, ambos revalidando `ClientContext`, ownership, associação de serviço, estado e grant por chamada. `SiteView` mínimo: opaco `id`, `owner_account_id`, `service_id`, domínio de apresentação, IDs relacionados de alojamento/base de dados e flags de elegibilidade concedidas pelo administrador. IDs de DB são resolvidos no servidor, nunca aceites do browser.
   - `iter_site_files(scope, site_id) -> Iterator[(relative_posix_path, Iterator[bytes])]`: export read-only em streaming, tenant-bound, sem path/root arbitrário, sem symlinks/special files, validação de traversal/nomes e política explícita para segredos. Revalidar autorização durante e ao finalizar o stream; cancelar ao atingir quota/timeout.
   - `database_dump(scope, site_id) -> (database_resource_id, Iterator[bytes])`: recurso DB derivado da associação do site no servidor, autorização/relação conta-serviço revalidada; snapshot consistente, read-only, sem credenciais no plugin/browser, com cancelamento e limites de tempo/tamanho.
   - Operações administrativas para lista filtrada, elegibilidade por conta/serviço, histórico e revogação, com identidade/permission Superadmin e auditoria no backend.
2. `core.private_temp_storage` (nova capacidade host-owned; **não existe atualmente**): `reserve(opaque id, account, service, site, max bytes, expiry) -> writable stream`; `publish`; `metadata(handle, owner)`; `metadata_for_admin(handle)`; `open_read(handle, owner) -> readable stream`; `delete(handle)`; `revoke(handle, actor, reason)`; `cleanup_expired(now)`; `count(owner)`. O host valida associações/limites por serviço e quota global, mantém raiz privada não selecionável, handles impossíveis de adivinhar, atomicidade/publicação incompleta invisível, permissão 0700/0600, expiração durável, revogação, limites de disco e fluxo de limpeza. Nenhum caminho físico é exposto ao plugin.
3. O Core host/catalog tem de aprovar `backup-manager`, `backup` e `core.private_temp_storage` em `PluginSource.port_keys`, com scopes Registry necessários, permissões/serviço e versão/manifesto explicitamente aceites. Manifesto não pode conceder essas aprovações. Tarefa periódica só pode ser usada depois de a capacidade/scheduler estar operacionalmente validada; por agora `initialize` faz limpeza oportunista se a store existir e tenta registar tarefa apenas quando o SDK fornece esse método.

## Modelo de fluxo quando os contratos existirem

O Core deriva a conta da sessão; o browser fornece somente o ID opaco do site selecionado. O plugin revalida `backup:view`, `ClientContext`, HostingContext e a porta de hosting; reserva quota por serviço antes de exportar; escreve entradas ZIP por chunks diretamente no handle privado; rejeita caminhos não relativos seguros, chunks inválidos e excesso de tamanho; revalida autorização antes de publicar; grava evento de auditoria; no download, verifica owner, validade, existência/eligibilidade do site e autorização outra vez; fluxo HTTP lê do handle sem carregar ZIP na memória. Revogação apaga o handle e bloqueia novos downloads. O store limpa expirados com scheduler host-owned e na inicialização/pedidos.

## Testes e limitações

`tests/test_backup_manager_reference.py` é a referência sintética 1.0.0 e testa ZIP, isolamento de duas contas, autorização, CSRF do harness, caminho perigoso, expiração do buffer e rotas administrativas. É apenas regressão de modelo; não prova integração com Core/loader e corresponde à implementação anterior in-memory.

O harness oficial de loader pode validar a distribuição instalada, resolução verificada, ativação/desativação, Core authorization/CSRF e falha fechada sem as ports. Isso prova integração do SDK/lifecycle, não exportação de recursos reais. Como não existem as portas host acima, os testes de exportação real, streaming store, download/revogação/expiração de artefactos, quotas de serviço e conclusão do ZIP completo não podem passar legitimamente nesta branch. Testes host-owned correspondentes pertencem aos contratos/implementações que ainda faltam. Não se afirma conclusão do critério MC-BACKUP-02.
