# 47Flare SSL Manager 0.1.0

Plugin independente compatível com Plugin Contract 1.0 / Core API 1.1.0. Esta versão contém modelos, reconciliação read-only por refs, diagnóstico conservador, sondagem HTTPS pública, consumer da capability candidate de inventário e interface no shell Mission Control. A branch e as capabilities continuam locais/candidate; não há distribuição SSL Manager aprovada nem ativada no catálogo DEV.

## Garantias nesta fase

- Descoberta não infere propriedade por hostname/SAN. A reconciliação pode associar observações apenas a Domain/Hosting/Server refs autorizadas e atuais do Core; a conta nunca é inferida nem persistida como autoridade local.
- A store privada do plugin pode persistir `server_ref`, Domain/Hosting refs e revisões para reconciliação, mas não persiste `account_id` nem `service_id` como autoridade. Consultas de cliente revalidam a associação atual no Resource Registry aprovado e derivam o contexto da sessão.
- A projeção pública contém apenas uma allowlist de metadados; não há modelo para chave privada.
- O parser Caddy e os readers de snapshots não acedem ao host. O consumer Servers Manager reconhece apenas snapshots sanitizados com nomes de ficheiro fixos; falta o producer host-owned ligado a uma fonte Caddy versionada e comprovadamente read-only.
- O reader Certbot consome apenas `certbot-inventory.json` sanitizado quando existir; sem snapshot responde unavailable. Não percorre `/etc/letsencrypt`, não executa CLI, não lê `live/`, `archive/`, hooks nem ficheiros `.pem`.
- A sondagem pública valida hostname/cadeia com o trust store do sistema, usa timeout limitado e mantém o resultado separado da origem. A capability de origem por `domain_ref` permanece separada e desativada; não faz parte da task `monitor_inventory`.
- Emissão e renovação lançam `RuntimeError` até existir uma porta de operações de servidor autorizada, tipada e auditada.
- CDN/proxy permanece `indeterminate` sem fonte host-owned versionada; não é inferido apenas por IP ou CNAME.
- O scheduler/worker tem release DEV documentada. Isso não aprova nem ativa este package; M2.5 ainda não executa monitorização periódica até composição/reader/storage/provider serem aprovados. Esta fase não declara nem emite notificações/eventos SSL.
- `OperationQueue`/`CertificateRepository` são implementações de referência SQLite para testes e laboratório. A migration privada v2 e as observações por `server_ref` estão preparadas para `core.plugin_storage`, mas não estão ativadas: o catálogo DEV ainda não aprovou o plugin. O acesso guardado por servidor só pode ser lido com refs autorizadas atuais do Core; hostname/SAN nunca autoriza uma conta.
- `host_contracts.py` valida a projeção pública candidate de inventário por `server_ref`, status, cursor, erros e metadados allowlisted. O Core host adapter autentica o transporte mTLS/HMAC e elimina DER/PEM antes de devolver a projeção. O agent e o Core filtram SAN/config para os Domains autorizados. A reconciliação persiste refs/revisões Registry, sem inferir ownership por hostname; wildcard não cria binding para o apex ou outros recursos. A implementação remota é candidata e ainda não está ligada a dados reais.
- `resolve_dns_snapshot` e `resolve_dns_snapshot_authorized` são lógica read-only local e não substituem a capacidade Core. A capability genérica `core.domain_dns_snapshot` está integrada na branch candidata `atlas/ssl-dns-snapshot-integration` (`55195004`): recebe `domain_ref`, deriva o FQDN do Registry, revalida autorização/revisão e expõe A/AAAA/CNAME/CAA, entre outros tipos limitados. Foi revista localmente (48 testes focados passaram), mas continua sem aprovação de catálogo ou publicação. DNSSEC sem confiança host explícita é `indeterminate`; CDN/proxy também.
- A interface lista e mostra detalhes apenas depois de revalidar Domain→Hosting→Server via `context.resources` com `ssl-manager:view` em cada pedido. Bindings locais guardam as refs e revisões; detach/transfer deixam o detalhe inacessível. Não existe port `ssl_manager.read`.
- `docs/SSL_MANAGER_M2_LAB_SCENARIO.md` descreve os oito passos com fixtures sintéticas; não contacta DNS público, servidores, ACME staging ou serviços Atlas.

## Contratos e dependências

- Plugin Contract 1.0 / Core API 1.1.0: factory, lifecycle, permissões, rota GET autorizada e task candidata `monitor_inventory`; task permanece fail-closed até aprovação e provider host-owned. M2.5 não declara operações mutáveis nem eventos/notificações.
- A interface lê Domain→Hosting→Server por `context.resources` e revalida conta, permissão, relações e revisões em cada pedido. Para a task `monitor_inventory`, o Core candidate usa reader task-bound e storage privada; scopes de leitura e entitlement são host-owned e ainda não aprovados para SSL no catálogo.
- Não existe dependência privada de código de Core, Domain Watcher, Servers Manager ou outro plugin. As relações Registry canónicas são Domain→Hosting (`domain-watcher.domain.hosted_on`) e Server→Hosting (`servers-manager.server.hosts_hosting`); a segunda requer listar Servers autorizados porque `related()` só percorre saída.
- A capability candidate read-only `servers_manager.certificate_inventory.v1` tem transporte Core/agent e consumer de snapshots sanitizados. Falta a source/producer real Caddy/Certbot, prova Linux das ACLs e teste com a fonte versionada. Nada nesta capability permite emissão/renovação.
- M3 continua separado: requer feed de lifecycle host-owned, identidade/entitlement de worker para operações, capability tipada do gestor nativo, Dispatcher oficial, retries e ensaio ACME staging. O feed, as políticas `notification_events` do manifesto e qualquer emissão ainda não estão aprovados/ativos.

## Desenvolvimento e validação

Execute os testes do package com `python -m unittest discover -s tests -p 'test_*.py'` a partir deste diretório; os testes usam apenas snapshots artificiais temporários. Build da wheel conforme `docs/core/PLUGIN_SDK_V1.md`, com ferramentas locais de build já aprovadas, wheel fora do repositório e instalação em venv descartável. Não ligar o package diretamente a servidores, sockets ou APIs admin; só a capability host-owned aprovada pode efetuar a descoberta. Não pedir certificados ACME reais.

## Pendências Atlas

O catálogo DEV ainda não contém `ssl-manager`. Para M2.5 faltam aprovação host-owned das port keys/scopes, source Caddy/Certbot real, transporte autenticado testado contra essa source e prova Linux não-root de ACL/atomicidade. A capability DNS genérica Core `core.domain_dns_snapshot` está implementada numa branch Core candidata e foi revista a nível de código, mas não está integrada na release, catálogo ou DEV; não conceder diretamente `core.dns_resolver`, que aceita nomes livres. Para M3 continuam pendentes o feed durável, capability de emissão/renovação, notificações oficiais e laboratório com domínio/servidor autorizados para ACME staging. Ver `docs/SSL_MANAGER_ATLAS_INTEGRATION_REQUEST.md`, `docs/SSL_MANAGER_M1.md` e `docs/SSL_MANAGER_M2_LAB_SCENARIO.md`.
