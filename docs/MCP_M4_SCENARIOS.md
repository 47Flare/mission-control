# Cenários operacionais MCP M4

Este guia descreve sequências que o cliente MCP pode chamar; não define um orquestrador autónomo. Os nomes dinâmicos são candidatos do snapshot M4 e só aparecem com catálogo, versão, scope, capability, conta/serviço e policy host-owned aprovados. Nenhuma policy de produção/DEV está ativa nesta branch.

## Criar cliente e atribuir package

1. `tools/list` (scope `mcp:read` + `mcp:admin`) confirma `core.packages.search` e `core.customers.create` quando a policy Core exata está presente.
2. `core.packages.search` pesquisa packages ativos e devolve nome/versão sem IDs.
3. `core.customers.create` envia nome de conta, nome de contacto, email e nome/versão exatos do package. O Core revalida o package no momento da execução.
4. O MCP recebe apenas a referência privada de operação necessária ao fluxo de confirmação; o Superadmin abre a página Core, revê o impacto e confirma com sessão+CSRF.
5. `assistant_actions_execute_approved` executa pelo broker existente. A resposta perdida depois do commit é reconciliada pelo receipt idempotente do `AdministrationStore`; o broker não faz segundo dispatch.

Estado: vertical HTTP OAuth/Core/MCP SDK com `AdministrationStore` SQLite sintético passou localmente e na CI Linux M4 #27. O teste cobre pesquisa de package, confirmação Core+CSRF, criação por `AdministrationStore` e receipt recovery sem segundo dispatch. A policy não é injetada pelo launcher, portanto a ação continua oculta por omissão fora do fixture; nenhum cliente real foi criado.

## Pesquisar cliente, serviços e recursos; associar recurso

1. `search_accounts` (Superadmin + `mcp:admin`) pesquisa apenas contas já consentidas e devolve rótulos sem IDs.
2. O Superadmin seleciona o contexto/conta na página Core autenticada; a conta não é argumento de ferramenta controlado pelo modelo.
3. `available_services`, `effective_permissions` e `account_entitlements` mostram o contexto live autorizado.
4. `search_resources` pagina só recursos autorizados do tipo/serviço ativos; `resolve_resource_reference` aceita correspondência exata única e devolve estado ambíguo quando há duplicados.
5. A ação tipada de associação usa a referência resolvida e a conta destino escolhida no Core; o pedido mostra origem e destino e exige confirmação privilegiada+CSRF. `assistant_actions_execute_approved` termina pelo Core Registry receipt.

Actions de associação candidatas validadas em verticais HTTP separados: `servers-manager.hosting.associate_account`, `servers-manager.site.associate_account`, `sql-manager.database.associate` e `domain-watcher.domain.associate_account`. Nenhuma está disponível no host/DEV sem as policies/grants exatas; a associação SQL pertence exclusivamente ao SQL Manager.

## Consultar situação financeira

1. Selecionar conta/serviço no Core.
2. `accounting-manager.receivables.list`; opcionalmente `accounting-manager.receivables.aging` ou `accounting-manager.billing.summary` se constarem no catálogo.

Estado: leitura list foi demonstrada por vertical HTTP. `receivables.create` no pin Accounting `7316c30` grava receipt de domínio na mesma transação e o vertical HTTP simula perda de ACK; o Core reconcilia sem redispatch. `receivables.reverse` continua withheld por não ter vertical equivalente nem prova de recovery.

## Consultar e responder a tickets

1. `ticket.list` localiza tickets dentro da conta autorizada; `ticket.get`, `ticket.history` e `ticket.thread` consultam o número apenas na mesma conta.
2. `ticket.create` ou `ticket.reply` exigem a permissão individual e confirmação Core; replay usa a chave idempotente e não duplica o comentário/ticket.

Estado: list/get/history/thread são actions read candidate; create/reply passaram verticais HTTP Core/MCP no pin Ticker 1.4.9. Ticket thread omite notas internas. Catálogo real continua desligado.

## Consultar domínios e quotas de email

1. `maily.domains.list` e `mailboxes.list` descobrem os recursos visíveis na conta selecionada.
2. `mailbox.quota` consulta quota sob o mesmo contexto; operações de suspend/reactivate/alias/delete pedem autorização e confirmação específicas.

Estado: domínio e quota passaram verticais HTTP sintéticos; as restantes escritas não devem ser inferidas da suite do plugin e permanecem sujeitas a policy/grant por Action ID.

## Consultar certificados, alojamentos, bases de dados e configuração

- Certificados: `inventory.by_domain`, `certificate.validity` e `domain.preflight` dependem dos providers SSL/DNS; ficam ocultos/indisponíveis se estes não estiverem registados e autorizados.
- Alojamentos/sites: `search_resources`/`resolve_resource_reference`, `servers-manager.hosting.associate_account` e `servers-manager.site.associate_account` cobrem inventário/associação candidate, sem alterar configuração do recurso.
- Bases de dados: `sql-manager.database.inventory` consulta apenas refs canónicas do Registry; `sql-manager.database.associate` é a única associação candidate para database. Create/delete/privileges exigem policies separadas e não ficam autorizadas por esta tranche.
- Configuração VHost: `vhost-manager.discover_configuration` depende de um provider operacional de snapshot; sem ele não é uma consulta executável.

## Criar e consultar backups

1. `backup-manager.archives.list` consulta metadados sob conta/serviço autorizados.
2. `backup-manager.archives.create` no pin Linux `f06114e` exige `backup:create` explícito, confirmação Core e replay idempotente. O vertical injeta perda da resposta depois de publicar o artefacto e verifica receipt + um único archive/dispatch.

O HEAD atualmente reportado pelo owner (`c28c139`) diverge desse pin e não contém o mesmo teste de crash recovery; não substituir o pin M4 sem revalidar a implementação. O conteúdo de backup/recursos nunca foi consultado nesta qualificação, que usou providers e dados sintéticos.

## Consultar inventário e criar acesso SFTP

1. Com `mcp:read`, chamar `sftp-manager.hosting.inventory` no alojamento resolvido sob a conta selecionada; o Core/Registry limita a conta e a permissão individual.
2. Com `mcp:write` e grant explícito `sftp-manager:create`, chamar `sftp-manager.hosting.create` com label e chave pública; o Core exige confirmação autenticada+CSRF antes da execução.
3. Executar a operação aprovada e reutilizar a mesma idempotency key em replay normal; o vertical confirma um único dispatch e não inclui a chave pública na resposta.

Estado: candidate `69d557a`, owner Linux CI #6 e CI M4 #27; vertical HTTP OAuth/Core/PluginManager e Core v1 inventário passam com agent/Registry sintéticos. `hosting.create` tem receipt resolver, mas se o ACK se perde depois do efeito o resultado fica `uncertain` e o broker não redispatcha; o agent não oferece consulta read-only por operation ID para confirmar e fechar o receipt. Não há agente real. Replace-key e revoke continuam fora do catálogo fixture e sem confirmação HTTP vertical.

## Limites de execução

- A composição conjunta M4 demonstrou 52 ações dos dez manifests sem colisões; cinco handlers reais Accounting e 47 probes dos outros candidatos foram registados no mesmo `PluginManager`. A composição não invoca esses handlers de negócio; os verticais HTTP continuam isolados por plugin, não uma sessão MCP executando todos os dez plugins.
- Existem 9 ferramentas Core estáticas, 52 actions declaradas pelos dez manifests e 2 actions Core candidate (54 IDs candidate no total). A composição descobre/regista as 52 ações plugin; apenas cinco são handlers de negócio reais na composição comum. O snapshot DEV ainda disponibiliza 5 ferramentas read-only anteriores e zero actions dinâmicas desta tranche.
- O MCP 0.4.0 ainda não tem wheels/hashes finais nem artefacto integrado. M3 0.3.0 mantém bundle independente e `archive_hash_attested=false`.
