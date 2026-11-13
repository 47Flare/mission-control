# Servers Manager — plugin Atlas 1.0.0

Package independente para inventário de servidores. Compatibilidade: Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1 e capacidades administrativas do Atlas. A publicação no DEV de 13-11-2026 fornece resolução de associação de serviço, contexto administrativo de conta, diretório autorizado e navegação por role. O plugin usa as portas allowlisted pelo host.

## Build e instalação isolada

Na raiz deste checkout, com setuptools 84.2.1 e wheel 0.48.0 já disponíveis:

```powershell
$env:SOURCE_DATE_EPOCH='1704067200'
python -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir C:\artefactos\servers-manager .
```

A wheel fornece `servers_manager:create_plugin` no entry point `47flare.core.plugins`. O host deve aprovar distribuição, hash, manifesto e fonte através do fluxo normal; instalar não ativa o plugin. Instalar em venv descartável com `--no-index --no-deps` e correr `pip check` antes da revisão do host.

## Persistência e configuração

O inventário vive numa SQLite privada do plugin. Por omissão usa o diretório de dados do utilizador que executa o Core (`%LOCALAPPDATA%\47Flare\servers-manager\inventory.sqlite3` no Windows ou `$XDG_DATA_HOME/47flare/servers-manager/inventory.sqlite3`, por omissão `~/.local/share/47flare/...`, em POSIX). POSIX aplica modo 0700 à pasta criada por omissão e 0600 ao ficheiro. Pode definir `servers-manager.database_path` na configuração normal do plugin para um caminho absoluto num diretório persistente, dedicado e gravável pelo serviço Core. O path não é um segredo. Backup/retensão dessa SQLite é responsabilidade da operação host. Alterações e associações geram eventos numa outbox local e são entregues ao `AuditSink` do Core, com IDs de servidor/conta e sem dados de ligação; falhas de auditoria ficam pendentes e são repetidas.

## Resource Registry e contas

O plugin declara `server` e publica `name`, `server_type` e `environment`, sem IP, endpoint, porta de gestão, SO, fingerprint ou referências de credenciais. Para cada conta associada regista um recurso account-scoped com referência externa igual ao UUID estável do servidor. O UUID não deriva de hostname/IP/nome. A associação fica também na tabela própria `server_accounts` e não duplica dados de conta.

Outboxes SQLite, com gerações por intenção, gravam sincronização e auditoria na mesma transação que as alterações do inventário. A API oficial idempotente `context.resources.register` reconcilia publicação/edição e mantém a revisão/ID enquanto ativo; `invalidate` revoga recursos desativados, arquivados ou desligados da conta. Falhas deixam o outbox pendente e são tentadas no próximo pedido Superadmin. A resolução requer contexto atual, por isso não ocorre no arranque sem identidade administrativa. Respostas de operações antigas não apagam intenções mais recentes, e conflitos de revogação confirmam-se apenas quando a intenção revogada continua atual. O Registry e o inventário não partilham transação distribuída.

O plugin consulta `core.account_directory.list_active()` para preencher um seletor com ID e nome das contas ativas. Antes de cada alteração valida os IDs via `core.account_context.resolve(account_id)`. Para publicar, pede `context.resources.resolve_service_id("servers-manager.inventory", context=...)` e entrega ao Registry o ID concreto da associação ativa; não persiste contextos nem cria associações. O catálogo e as associações continuam host-owned; o operador tem de ativar a associação do serviço para cada conta.

## Autorização e limites

As rotas usam `core:authenticated`, os handlers confirmam Superadmin e o Core valida CSRF/sessão. A extensão oficial `navigation.roles` oculta o menu a clientes e o guard do Core devolve 403 às rotas registadas para identidades com role diferente. Não existe interface de cliente nem ligação remota. Não se executam SSH, comandos, descoberta, DNS, firewall, Proxmox, SQL remoto, nem ações nos servidores.

O contrato de serviço resolve associações, mas não as provisiona; essa ação continua reservada à administração Atlas. Os recursos são account-scoped, sem uma relação Registry adicional para contas. O plugin conserva SQLite própria; não lê bases do Core.

## Testes

`tests/test_servers_manager.py` cobre schema e validação, CRUD, relações muitos-para-muitos, contas ausentes, archive, metadados, outbox/retry de Registry e auditoria, associações aceites/recusadas pelo Registry real, autorização Superadmin, lifecycle de composição e CSRF.
