# Release Atlas MC-LOGS-02 — `atlas-mc-logs-02-a4c7ea7`

## Publicação

- Data: 2026-11-28 (UTC).
- Release Core: `atlas-mc-logs-02-a4c7ea7`.
- Baseline ativa antes da publicação: `atlas-sftp-storage-01-c0d8f73`.
- Branch: `feature/mc-logs-02`.
- Commit da implementação publicada: `a4c7ea7ed1ae4c467b48a502dd9a3bfa2dbe7cd5`.
- A publicação usou o procedimento host-owned de release, sem instalar ou alterar wheels.

## Alterações

- Adicionada a interface administrativa **Logs e Auditoria**, integrada no Dashboard Shell e protegida por autorização Superadmin no servidor.
- Agregadas fontes de auditoria existentes numa consulta somente de leitura, com filtros e paginação, sanitização e separação de retenção.
- Adicionada uma fachada de auditoria para plugins, vinculada à identidade do plugin pela composição do Core.
- Evoluído o esquema existente de auditoria de v1 para v2 de forma aditiva. Não foi criado um sistema paralelo de auditoria.
- Documentados o contrato de auditoria para plugins e as limitações de eventos que ainda não são emitidos.

## Validação após publicação

- Core e worker ativos; health público do Core: HTTP 200.
- Plugin Manager: oito plugins com Desired=Applied ativo: Backup Manager 1.3.0, Core2 Reference 1.0.0, Domain Watcher 0.2.5, Maily 1.7.3, Servers Manager 1.5.7, SFTP Manager 0.3.1, SQL Manager 0.7.19 e Ticker 1.4.3.
- Rota da central sem sessão: HTTP 401, conforme esperado para conteúdo administrativo.
- A interface foi aberta no Chrome com uma sessão Superadmin já autenticada; as fontes indicadas pela página estavam disponíveis. A validação visual do filtro para SQL Manager não foi concluída nesta sessão de automação.
- A validação local mais recente da implementação executou 60 testes focados, todos aprovados, além de compilação e `git diff --check`.

## Diagnóstico SQL Manager 0.7.19

A auditoria histórica disponível para `resource_authorization.revalidate` registou o evento `authorization_revalidation_denied` com o reason-code sanitizado `authorization_state_unavailable`, na etapa `revalidate`, e permissão `admin:resources:authorize`. O registo histórico não tinha identificador de correlação. A central expõe a fonte `resource_authorization_audit`; este resultado não identifica uma causa mais profunda do estado indisponível e não autoriza contornar a revalidação. O diagnóstico foi comunicado ao agente SQL Manager.

## Backup e rollback

- Backup consistente anterior à promoção: `/opt/47flare-core-standalone/private-backups/atlas-mc-logs-02-20261128T034225Z`.
- Foram salvaguardadas 13 bases SQLite pela Online Backup API; a migração preservou os registos existentes.
- Referência de rollback: `/opt/47flare-core-standalone/current-rollback-atlas-mc-logs-02`, apontando para a release anterior `atlas-sftp-storage-01-c0d8f73`.
- Para rollback, seguir o procedimento host-owned de releases Core, restaurando a referência anterior e os dados apenas se necessário e com reconciliação das escritas posteriores. Não substituir diretamente as SQLite operacionais por uma cópia antiga.

## Âmbito

Não foram alterados plugins, permissões, dados de clientes, CT 247 nem integrações externas. A publicação não valida operações SQL nem o fluxo phpMyAdmin.
