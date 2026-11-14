# Servers Manager S04B — plano

Base: `feature/servers-manager`, commit `4e7c92842bf63954f295955ba5229c7036f98539`; remoto confirmado no mesmo HEAD. Estado inicial schema 4, distribuição 1.3.0. A S04B incrementa para schema 5 e distribuição 1.4.0, sem instalar no DEV.

## Contratos e fontes consultadas

- Plugin Contract v1.0 e Core API 1.1.0; SDK oficial na referência local `feature/atlas-plugin-infrastructure`.
- Resource Registry v1; branch `feature/atlas-resource-registry`, HEAD sincronizado `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`.
- Contratos de contexto/diretório de contas/resolução de associação ativa; branch `feature/atlas-admin-plugin-contracts`, HEAD sincronizado `c833ac3c9d2044dc19c70b726329209682408dad`.
- SQL Manager, documentação e manifestos apenas; branch `feature/sql-manager-plugin`, HEAD `6fa471a6d8a39d65e6caff75951180fcc385501a`. A integração prevista usa somente `context.resources` como descoberta, sem porta direta, import, SQL ou acesso à persistência do plugin.

## Modelo e Registry previstos

Adicionar `database_services`, `database_service_accounts`, refs/outbox/relações e `databases`, `database_accounts`, `site_databases` e checkpoints/outbox de recursos e relações. IDs aleatórios estáveis são independentes de hostname, porta, nome real de base e localização.

`database_service` aceita anfitrião opcional; `database` exige serviço principal. Contas de base são subset das contas do serviço. Site↔base é M:N e cada edge só existe na conta com autorização simultânea de site e base. Arquivo é administrativo, mantém registos e revoga edges/recurso sem apagar dependências nem contactar serviços reais.

Tipos Registry v1 novos: `database_service` e `database`. Relações a declarar pelo provider: server/VM/container→database_service, database_service→database e site→database. Metadados mínimos omitem endpoint, hostname, porta, versão de motor e nome real da base; o estado será apresentado como administrativo/declarativo e não como disponibilidade operacional.

## SQL Manager e interoperabilidade futura

O SQL Manager (documento `docs/SQL_MANAGER_ATLAS_PORT_V1.md`) é a autoridade operacional para criar/apagar bases, utilizadores, grants e phpMyAdmin. O inventário não executa essas ações. O manifesto do SQL Manager existente declara `database`, mas não declara relações com Servers Manager; a integração futura requer que o host aprove os scopes de leitura necessários e que ambos os plugins usem IDs Registry estáveis. A documentação S04B exige contrato host-owned de ingestão/reconciliação com origem autorizada, external ID idempotente, conta/serviço, operação confirmada, tombstones/revogação e tratamento de renomeação/migração. Este contrato ainda não existe nos SDK consultados; não será inventado nem implementado nesta missão.

## Baseline

## Resultado da implementação

Schema 5 migra aditivamente a partir do schema 4. O serviço usa a mesma outbox/referência genérica por tipo de recurso que o sincronizador consome. A implementação valida serviço e associação de conta ativa via `resolve_service_id` e resolve relações apenas por referências Registry da mesma conta. Atualizações mantêm IDs estáveis; revogações desassociam primeiro as relações e invalidam depois o recurso. Dependências ativas/publicadas bloqueiam remoção de associações e arquivo dos pais.

Manifesto 1.4.0 declara os tipos `database_service` e `database` e cinco relações. Metadados sensíveis foram excluídos da allowlist e verificados contra `SQLiteResourceRegistry` real. O plugin mantém integração SQL Manager fora de escopo: não existe contrato host-owned de ingestão operacional entre plugins.

`tests/test_servers_manager.py`: 40 testes passaram, incluindo migração schema 4→5, validação de isolamento, CRUD HTTP, CSRF e publicação/update/revogação das novas relações no Registry SQLite real. A instalação DEV é excluída nesta missão. Wheel, SHA-256, commit e resultado de push serão registados após build e validação final.
