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
- O scheduler/worker e Notification Dispatcher têm releases DEV documentadas. Isso não aprova nem ativa este package; não existe emissão automática, monitorização periódica nem entrega de eventos SSL até composição/portas/políticas serem aprovadas.
- `OperationQueue`/`CertificateRepository` são implementações de referência SQLite para testes e laboratório; não estão ligadas ao Core, não são migradas no arranque e não substituem uma storage port Atlas.
- `resolve_dns_snapshot` usa o resolver do sistema para A/AAAA; não afirma validar DNSSEC/CAA e não extrai CNAME chains. `resolve_dns_snapshot_authorized` normaliza A/AAAA/CNAME/CAA/DNSSEC/CDN fornecidos por um provider read-only aprovado, ainda sem ligação ao provider oficial.
- A interface tem listagem filtrável/paginada e detalhe por domínio através de `ssl_manager.read` host-scoped. O detalhe identifica separadamente a ausência de observação da origem e do endpoint público.
- `docs/SSL_MANAGER_M2_LAB_SCENARIO.md` descreve os oito passos com fixtures sintéticas; não contacta DNS público, servidores, ACME staging ou serviços Atlas.

## Contratos e dependências

- Plugin Contract 1.0 / Core API 1.1.0: factory, lifecycle, permissões, rota GET autorizada, tarefa periódica e políticas candidatas de notificação. As duas últimas só operam quando aprovadas na composição Atlas.
- Resource Registry v1: reservado para fase posterior; a associação de ownership/serviço de certificados órfãos ainda não está definida. O manifesto não declara recurso Registry nesta versão.
- Nenhuma dependência direta de Core, Domain Watcher, Servers Manager ou outro plugin.
- Capacidade necessária para operações futuras: porta host aprovada para inventário/ação por servidor com identidade de operação, idempotency key, auditoria, timeout e allowlist dos executáveis e argumentos.
- Capacidades necessárias para automação: consumer/contexto de evento de domínio/alojamento, identidade worker account-scoped com entitlement, ligação da scheduler/worker aprovada, storage privada, lock por conjunto de nomes e aprovação do host das políticas de notificação.

## Desenvolvimento e validação

Execute os testes do package com `python -m unittest discover -s tests -p 'test_*.py'` a partir deste diretório; os testes usam apenas snapshots artificiais temporários. Build da wheel conforme `docs/core/PLUGIN_SDK_V1.md`, com ferramentas locais de build já aprovadas, wheel fora do repositório e instalação em venv descartável. Não ligar o package a servidores reais, não apontar a sockets/admin APIs e não pedir certificados ACME reais.

## Pendências Atlas

Confirmar reserva do ID `ssl-manager`, aprovação da distribuição e das port_keys, consumo/contexto de eventos, modelo de domínio/hosting e porta read-only/operacional do Servers Manager. Scheduler, storage e Notification Dispatcher estão documentados como componentes DEV; a integração do SSL Manager aguarda aprovação e contexto de execução. Ver `docs/SSL_MANAGER_M1.md` e `docs/SSL_MANAGER_M2_LAB_SCENARIO.md`.
