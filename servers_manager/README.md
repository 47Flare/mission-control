# Servers Manager — plugin Atlas 1.0.0

Package independente para inventário de servidores. Compatibilidade: Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1, conforme a referência `feature/atlas-resource-registry` (código base local `b4f8953`; release DEV documentada como `atlas-resource-registry-798cde5`). Não importa módulos Core no runtime.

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

Outboxes SQLite, com gerações por intenção, gravam sincronização e auditoria na mesma transação que as alterações do inventário. A API oficial idempotente `context.resources.register` reconcilia publicação/edição e mantém a revisão/ID enquanto ativo; `invalidate` revoga recursos desativados, arquivados ou desligados da conta. Falhas deixam o outbox pendente, são apresentadas como pendentes e tentadas no próximo pedido e no arranque. Respostas de operações antigas não apagam intenções mais recentes, e conflitos de revogação confirmam-se apenas quando a intenção revogada continua atual. O Registry e o inventário não partilham transação distribuída.

O Registry só aceita o registo quando o serviço `servers-manager.inventory` está ativo e associado à conta no catálogo gerido pelo host. Core API 1.1.0 não fornece ao plugin uma API genérica de listagem de contas, associação de serviços ou criação de serviços; o formulário recolhe IDs oficiais inseridos pelo Superadmin e o Registry rejeita IDs/associações inválidos. Assim, ainda não há seletor de contas nem onboarding autónomo de associações. A operação host tem de criar/ativar a associação de serviço para cada conta antes da publicação. Não é permitido resolver isto lendo SQLite interna do Core.

## Autorização e limites

O contrato v1 não permite permissões `admin:*` próprias de plugins; as rotas usam a política oficial `core:authenticated` e cada handler confirma `Identity.role == superadmin` antes de qualquer leitura/escrita. O Core valida CSRF e sessão em cada escrita. O contrato de navegação também não permite filtrar por papel: a ligação do menu aparece a utilizadores autenticados, mas o backend devolve 403 a qualquer pessoa que não seja Superadmin. Não existe interface de cliente nem ligação remota. Não se executam SSH, comandos, descoberta, DNS, firewall, Proxmox, SQL remoto, nem ações nos servidores.

Limitações da S01: falta ao Core um serviço genérico de contas/serviços para preencher um seletor e provisionar associação; a configuração de serviços continua host-owned. Os recursos publicados são referências por conta, não uma relação Registry entre servidor e conta (a conta é o scope nativo do Registry). Uma integração operacional completa só pode ocorrer depois das associações de serviço host serem provisionadas. O Atlas não tem uma porta genérica StoragePort; o plugin administra a sua própria SQLite fora do Core, sem aceder a dados Core.

## Testes

`tests/test_servers_manager.py` cobre schema e validação, CRUD, relações muitos-para-muitos, contas ausentes, archive, metadados, outbox/retry de Registry e auditoria, associações aceites/recusadas pelo Registry real, autorização Superadmin, lifecycle de composição e CSRF.
