# Maily M5 — associações e gestão contratual

## Implementado nesta versão

Maily 1.6.0 mantém o Plugin Contract v1.0 e Core API 1.1.0. Usa `core.plugin_storage`, `core.account_context`, `core.account_directory`, `core.service_entitlements`, `context.resources.own_services()` / `resolve_service_id()` e `core.dns_resolver`, conforme as portas já aprovadas pela fonte estática Maily do Core.

- As associações de domínio e caixa são explícitas, isoladas por conta, revogáveis e auditadas. A reatribuição de um recurso ainda ativo é recusada; uma associação revogada não é reativada implicitamente.
- O inventário do Stalwart é somente leitura. O cliente vê apenas domínios associados e caixas com associação ativa explícita.
- Os tetos são lidos do contrato `core.service_entitlements`: `mailboxes` em `count` e `storage` em `bytes`. Utilização, quota alocada e limite contratado são apresentados separadamente. Limites ausentes ou inválidos bloqueiam escrita.
- A migração v2 só acrescenta metadados/tabelas privadas do Maily. Não altera caixas, domínios, quotas ou dados do Core.
- Os gates de criação, alteração e eliminação remotas continuam desligados. Diagnóstico JMAP, consulta de inventário, DKIM e DNS são operações de leitura.

## Publicação e gates operacionais

A publicação desta versão exige instalar a wheel no venv do Core DEV e reiniciar o serviço modular através do procedimento de release preservada. A fonte estática Maily do Core já declara o nome da distribuição, entry point e portas aprovadas; a lista de plugins instaláveis em `instance/plugins.json` é um catálogo adicional e não é necessária para essa fonte.

O catálogo de serviços de contas é distinto do catálogo de plugins. A entrada `maily.email` tem de ser confirmada na administração autenticada do Core; este pacote não cria serviços nem associa clientes automaticamente. Os formulários administrativos só associam um serviço ativo que `own_services()` devolver para o contexto autorizado.

Não foi criado serviço nem associação de cliente por acesso direto à base de dados. As operações requerem uma sessão Superadmin legítima e CSRF do Core. Não guardar sessões ou credenciais neste pacote.

## Estado atualizado

Consultar [`maily-m5.1.md`](maily-m5.1.md) para a validação funcional posterior, publicação Maily 1.6.1, serviço registado e resultado DNS corrigido.
