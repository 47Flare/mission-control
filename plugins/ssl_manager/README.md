# 47Flare SSL Manager 0.1.0

Plugin independente compatível com Plugin Contract 1.0 / Core API 1.1.0. Esta versão contém modelos, estado, diagnóstico conservador, sondagem HTTPS pública com trust store do sistema, parsers de snapshots Caddy/Certbot e interface inicial. Não está aprovada nem ativada por qualquer catálogo Atlas.

## Garantias nesta fase

- Descoberta não associa certificados a contas, serviços ou clientes.
- A store privada de certificados não persiste account/service/server IDs. Consultas de cliente só podem usar uma porta host-scoped ou Resource Registry aprovado que derive o contexto da sessão.
- A projeção pública contém apenas uma allowlist de metadados; não há modelo para chave privada.
- O adaptador Caddy lê apenas a configuração JSON fornecida pelo chamador e não lê o armazenamento Caddy.
- O adaptador Certbot lê apenas um snapshot JSON de metadados públicos. Não percorre `/etc/letsencrypt`, não lê `live/`, `archive/`, hooks nem ficheiros `.pem`.
- A sondagem pública valida hostname/cadeia com o trust store do sistema, usa timeout limitado e devolve resultado separado da observação de origem. Não existe ainda sondagem de origem via servidor autorizado.
- Emissão e renovação lançam `RuntimeError` até existir uma porta de operações de servidor autorizada, tipada e auditada.
- O proxy Cloudflare é apenas observação de topologia e não produz diagnóstico de erro automaticamente.
- O scheduler/worker tem release DEV documentada. Isso não aprova nem ativa este package; M2.5 ainda não executa monitorização periódica até composição/reader/storage/provider serem aprovados. Esta fase não declara nem emite notificações/eventos SSL.
- `OperationQueue`/`CertificateRepository` são implementações de referência SQLite para testes e laboratório. A migration privada v2 e as observações por `server_ref` estão preparadas para `core.plugin_storage`, mas não estão ativadas: o catálogo DEV ainda não aprovou o plugin. O acesso guardado por servidor só pode ser lido com refs autorizadas atuais do Core; hostname/SAN nunca autoriza uma conta.
- `host_contracts.py` valida a `PublicInventoryResponse` candidate do schema Servers Manager `612ff72e0ac882af7eeff19e16c2421854c4b6ad`, por `server_ref`, status, cursor, errors e metadados allowlisted. O host mantém o envelope de scope proof e transforma a página do agente em projeção pública sem DER/PEM. A reconciliação liga nomes projetados por correspondência exata aos nomes canónicos dos Domains resolvidos pelo Registry e persiste refs/revisions, sem inferir ownership; wildcard não cria binding para o apex ou outros recursos. O probe de origem usa capability separada, autenticada, com `server_ref` + `domain_ref`; não aceita hostname e permanece desativado por omissão e fora do worker. Provider/runtime continua por aprovar e indisponível.
- `resolve_dns_snapshot` usa o resolver do sistema para A/AAAA; não afirma validar DNSSEC/CAA e não extrai CNAME chains. `resolve_dns_snapshot_authorized` normaliza A/AAAA/CNAME/CAA/DNSSEC/CDN fornecidos por um provider read-only aprovado, ainda sem ligação ao provider oficial.
- A interface lista e mostra detalhes apenas depois de revalidar Domain→Hosting→Server via `context.resources` com `ssl-manager:view` em cada pedido. Bindings locais guardam as refs e revisões; detach/transfer deixam o detalhe inacessível. Não existe port `ssl_manager.read`.
- `docs/SSL_MANAGER_M2_LAB_SCENARIO.md` descreve os oito passos com fixtures sintéticas; não contacta DNS público, servidores, ACME staging ou serviços Atlas.

## Contratos e dependências

- Plugin Contract 1.0 / Core API 1.1.0: factory, lifecycle, permissões, rota GET autorizada e task candidata `monitor_inventory`; task permanece fail-closed até aprovação e provider host-owned. M2.5 não declara operações mutáveis nem eventos/notificações.
- Resource Registry v1: reservado para fase posterior; a associação de ownership/serviço de certificados órfãos ainda não está definida. O manifesto não declara recurso Registry nesta versão.
- Não existe dependência privada de código de Core, Domain Watcher, Servers Manager ou outro plugin. As relações Registry oficiais propostas para autorização são Domain→Hosting (`domain-watcher.domain.hosted_on`) e Server→Hosting (`servers-manager.server.hosts_hosting`); a segunda requer listar Servers autorizados porque `related()` só percorre saída.
- Capacidade necessária para operações futuras: porta host aprovada para inventário/ação por servidor com identidade de operação, idempotency key, auditoria, timeout e allowlist dos executáveis e argumentos.
- Capacidades necessárias para automação: consumer/contexto de evento de domínio/alojamento, identidade worker account-scoped com entitlement, ligação da scheduler/worker aprovada, storage privada, lock por conjunto de nomes e aprovação do host das políticas de notificação.

## Desenvolvimento e validação

Execute os testes do package com `python -m unittest discover -s tests -p 'test_*.py'` a partir deste diretório; os testes usam apenas snapshots artificiais temporários. Build da wheel conforme `docs/core/PLUGIN_SDK_V1.md`, com ferramentas locais de build já aprovadas, wheel fora do repositório e instalação em venv descartável. Não ligar o package diretamente a servidores, sockets ou APIs admin; só a capability host-owned aprovada pode efetuar a descoberta. Não pedir certificados ACME reais.

## Pendências Atlas

Confirmar reserva do ID `ssl-manager`, aprovação da distribuição/port keys, `core.worker_resource_reader` (`WORKER_RESOURCE_READER_V1`) read-only, scopes Registry, eventos Domain→Hosting e capabilities read-only do Servers Manager. A capabilty DNS genérica proposta em `docs/SSL_MANAGER_HOST_CONTRACT_PROPOSAL.md` é Core-owned/reutilizável e fica fora da aprovação M2.5. Scheduler, storage e Notification Dispatcher existem em DEV, mas a integração do SSL Manager aguarda aprovação e contexto de execução. Ver `docs/SSL_MANAGER_M1.md`, `docs/SSL_MANAGER_M2_LAB_SCENARIO.md` e a proposta de contratos.
