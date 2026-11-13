# Domain Watcher — descoberta DW-01

## Base e SDK

- Branch da missão: `feature/domain-watcher`.
- Contrato base da branch: Core API 1.1.0 / Plugin SDK v1; extensão Resource Registry validada separadamente contra Atlas `b4f8953`.
- Plugin autónomo com manifesto, `create_plugin()` e lifecycle `register`, `initialize`, `shutdown`.
- Usa API pública: composição por `CoreServices.plugin_ports`, políticas do PluginContext, identidade, contexto de cliente, auditoria, CSRF e menu PT/EN.

## Capacidades confirmadas e lacunas

| Capacidade | SDK v1 | Consequência para Domain Watcher |
|---|---|---|
| Lifecycle, manifesto, rotas e permissões | Disponível | Integração via plugin; autorização e CSRF continuam no Core |
| Identity e ClientContext | Disponível | A conta ativa deve vir do contexto Core, validada em cada acesso |
| `plugin_ports` | Disponível | Permite adapters host-owned; bundle limita-se às portas de persistência/contas da feature |
| Resource Registry v1 via `context.resources` | Disponível no snapshot Atlas `b4f8953` e publicado em DEV | Quando disponível, Domainer publica só `domain`; leitura é scope aprovado pelo host. Sem Registry, o domínio permanece local |
| Store genérica durável de plugin | Não identificada | Core/host deve fornecer Domain/Monitor repositories; sem store não há registo durável |
| Scheduler periódico supervisionado | Não identificado | `run_once()` é autónomo; Core/integração tem de o agendar |
| Outbox/entrega de notificações | Não identificada | Eventos estruturados podem ficar pendentes; email/push não operacional |
| Directory oficial de contas por ID | Não identificado como contrato genérico do SDK | Associação administrativa a conta e resolução do `service_id` provider requerem porta host-owned `account_directory` (`exists`, `service_id`) |
| Event bus / entrega de eventos | Não operacional; `events` é metadata | Eventos estruturados ficam pendentes; email/push não podem ser prometidos |

## Delimitação funcional

Domain Registry gere domínios, associações a contas, desafio/prova DNS TXT e arquivo. O inventário Hosting anterior foi removido para o Servers Manager; ver contrato de migração.

O motor HTTP/HTTPS tem execução pontual independente do scheduler. Revalida DNS/IP em redirects e conserva TLS/SNI. Control targets medem a observabilidade; quando o monitor perde conectividade, o estado é `UNKNOWN`, sem criar indisponibilidade falsa. Incidentes abrem/recuperam por limiares e manutenção marca supressão em eventos.

Para descoberta partilhada, o manifesto declara apenas `domain`. O publisher usa `context.resources`; o host aprova `resource_read_types` para cada consumidor. Registar requer associação ativa do serviço provider à conta. Servidores e alojamentos pertencem ao Servers Manager. Resource Registry v1 não permite ao Domainer criar relação cross-provider Domain→Hosting mantendo Servers como autoridade; ver contrato de migração.

## Limites

O plugin não altera Core, tabelas privadas, serviços compartilhados, DNS de clientes, servidores, Proxmox, Caddy/Nginx ou aplicações de alojamento. Não faz SSH/SFTP. Nenhum teste acede à internet/serviço real. A configuração operacional do Atlas depende de persistência oficial, scheduler supervisionado, outbox/dispatcher e validação de rede. Consulte [requisitos obrigatórios e melhorias futuras](domain-watcher-core-requirements.md).
