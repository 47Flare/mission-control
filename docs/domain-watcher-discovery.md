# Domain Watcher — descoberta DW-01

## Base e SDK

- Branch da missão: `feature/domain-watcher`.
- Contrato efetivo inspecionado: Core API 1.1.0 / Plugin SDK v1.
- Plugin autónomo com manifesto, `create_plugin()` e lifecycle `register`, `initialize`, `shutdown`.
- Usa API pública: composição por `CoreServices.plugin_ports`, políticas do PluginContext, identidade, contexto de cliente, auditoria, CSRF e menu PT/EN.

## Capacidades confirmadas e lacunas

| Capacidade | SDK v1 | Consequência para Domain Watcher |
|---|---|---|
| Lifecycle, manifesto, rotas e permissões | Disponível | Integração via plugin; autorização e CSRF continuam no Core |
| Identity e ClientContext | Disponível | A conta ativa deve vir do contexto Core, validada em cada acesso |
| `plugin_ports` | Disponível | Permite adapters host-owned; publicação exige allowlist/composição pelo host |
| Store genérica durável de plugin | Não identificada | Core deve fornecer Domain/Hosting/Monitor repositories; sem store não há registo durável |
| Scheduler periódico supervisionado | Não identificado | `run_once()` é autónomo; Core/integração tem de o agendar |
| Outbox/entrega de notificações | Não identificada | Eventos estruturados podem ficar pendentes; email/push não operacional |
| Directory oficial de contas por ID | Não identificado como contrato fornecido | Hosting Registry requer adapter Core `exists(account_id)` |
| Publicação de serviços inter-plugin | Não identificada | Provider requer injeção allowlisted e acesso request-bound definido para esta feature |

## Delimitação funcional

Domain Registry e Hosting Registry são módulos independentes, ambos com persistência substituível. O primeiro gere domínios, associações a contas, desafio/prova DNS TXT e arquivo. O segundo gere servidores de alojamento, distinção proprietário físico/gestor operacional, endpoints permitidos, associações conta-servidor muitos-para-muitos, atribuição domínio-servidor e histórico.

O motor HTTP/HTTPS tem execução pontual independente do scheduler. Revalida DNS/IP em redirects e conserva TLS/SNI. Control targets medem a observabilidade; quando o monitor perde conectividade, o estado é `UNKNOWN`, sem criar indisponibilidade falsa. Incidentes abrem/recuperam por limiares e manutenção marca supressão em eventos.

## Limites

O plugin não altera Core, tabelas privadas, serviços compartilhados, DNS de clientes, servidores, Proxmox, Caddy/Nginx ou aplicações de alojamento. Não faz SSH/SFTP. Nenhum teste acede à internet/serviço real. A configuração operacional do Atlas depende de persistência oficial, scheduler supervisionado, outbox/dispatcher e validação de rede. Consulte [requisitos obrigatórios e melhorias futuras](domain-watcher-core-requirements.md).
