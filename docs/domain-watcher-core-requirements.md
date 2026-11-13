# Domain Watcher — requisitos do Core

**Estado da candidata:** branch feature/domain-watcher; SDK de execução Core API 1.1.0 / Plugin SDK v1. Este documento é a lista de integração para Core/Atlas. Distingue o que é obrigatório para as funções pedidas do que pode ser adiado.

## Resumo de decisão

O Core SDK v1 já fornece lifecycle de plugin, manifesto, composição explícita, permissões por rota/método, CSRF, Identity, ClientContext, AuthorizationService, AuditSink, CoreConfig e CoreServices.plugin_ports.

O SDK v1 **não fornece** um contrato genérico de store para plugins, scheduler, entrega de eventos/notificações, publicação de serviços de plugins ou uma consulta de contas por ID. O Domain Watcher não acede às tabelas privadas do Core para colmatar essas lacunas.

O bundle proposto abaixo usa plugin_ports; é um contrato de feature do Domain Watcher, não uma capacidade que o SDK já inclua automaticamente. Até adapters obrigatórios serem ligados, a interface pode ser desenvolvida, mas o produto não deve ser declarado operacional.

## Requisitos obrigatórios

### A. Carregar e autorizar o plugin

1. O host deve allowlistar a distribuição 47flare-domain-watcher, conferir o manifesto (api_min/api_max 1.1.0) e ativar a composição explicitamente através do fluxo oficial do Plugin SDK v1. A mera instalação da wheel não autoriza nem ativa código.
2. O host injeta um bundle limitado por plugin através de CoreServices.plugin_ports["domain-watcher"]. Não expor conexões, sessões, tokens, tabelas ou serviços globais.
3. O plugin regista as políticas abaixo por PluginContext; o Core continua a avaliar a autorização e CSRF em cada pedido. Revogações devem ter efeito no pedido seguinte.
4. O Core deve fornecer Identity.current_identity() e o resolver CoreServices.client_context(). Para clientes, o escopo é sempre ClientContext.access_account_id; account_id do pedido nunca é autoridade. Superadmin requer simultaneamente permissão autorizada pela rota e Identity.role == "superadmin" nos handlers administrativos.
5. A integração mantém os IDs de conta como referências aos registos Core. Não cria cópias locais de contas/utilizadores. account_directory.exists(account_id) deve consultar o diretório oficial e falhar fechado.
6. CoreServices.audit permanece disponível. Operações administrativas e transferências devem ter registo de auditoria; nunca incluir desafio TXT, tokens, credenciais ou conteúdo de sessão.

### B. Persistência Domain/Hosting — obrigatória para registos utilizáveis

O bundle tem de fornecer:

| Chave | Contrato | Obrigatório |
|---|---|---:|
| domain_repository | DomainRepository de domain_watcher/contracts.py | Sim |
| hosting_repository | HostingRepository de domain_watcher/contracts.py | Sim |
| account_directory | método exists(account_id) -> bool | Sim |
| clock | método now() -> datetime com timezone | Recomendado; usa UTC local se omitido |

O adapter de persistência deve ser host-owned, namespace domain-watcher, isolado da store de identidade, transacional e durável. Pode usar a store de plugins aprovada pelo Atlas quando existir. A interface não autoriza o plugin a abrir a SQLite do Core nem a criar tabelas privadas em bases alheias.

Garantias necessárias:

- unicidade de domínio canónico e chave de servidor;
- transação atómica para associação, histórico, arquivo e atualizações de servidor;
- referência válida de conta consultada no Core antes de associar;
- associação conta-servidor muitos-para-muitos e histórico conservado;
- no máximo uma associação domínio-servidor ativa, com atribuições anteriores encerradas preservadas;
- isolamento de conta e paginação/limites nos métodos de consulta;
- gravação/rollback coerentes se uma escrita de associação falhar;
- persistência de desafios como hash/expiração/uso único, resultados, transições e outbox pendente;
- migrações versionadas, concorrência/CAS ou locks por recurso, disponibilidade explícita, backup/restore e políticas de retenção.

Não ativar composição sem os dois repositórios e o diretório de contas compatíveis. A indisponibilidade dos adapters de monitorização não deve impedir os blueprints de Domain Registry e Hosting Registry de carregar.

### C. Permissões que o Core tem de conseguir conceder

As strings são introduzidas pelo plugin nas políticas do SDK. O Core/administrador deve permitir grants e revogações por utilizador/conta sem converter a visibilidade do menu numa decisão de acesso.

| Permissão | Utilização |
|---|---|
| domain-watcher:view | Painel e lista de domínios/monitores no escopo ativo |
| domain-watcher:add | Iniciar e confirmar verificação DNS TXT |
| domain-watcher:manage | Metadados, arquivo autorizado e criação de monitores |
| domain-watcher:admin | Registo/associação/arquivo global, manutenção e execução manual, além do papel Superadmin |
| domain-watcher:preferences | Preferências individuais; flag administrativa exige Superadmin |
| domain-watcher:hosting-view | Consultar servidores explicitamente disponibilizados e hosting de um domínio do escopo |
| domain-watcher:hosting-admin | CRUD/arquivo de servidores e associações conta-servidor/domínio-servidor, além do papel Superadmin |
| domain-watcher:registry-view | Capacidade de consulta por plugins consumidores através do provider versionado |

As verificações Superadmin são adicionais às políticas. Permissões de cliente nunca incluem hosting-admin. Todos os handlers de cliente validam novamente domínio/servidor no access_account_id atual, inclusive após uma troca de conta ativa.

### D. Provider seguro para outros plugins — obrigatório antes de qualquer consumidor

O Plugin SDK v1 permite ao host selecionar PluginSource.port_keys, mas não tem register_service/service discovery nem contexto de autorização request-bound para chamadas entre plugins. Para publicar o inventário sem imports/tabelas privadas:

1. O host deve disponibilizar uma porta request-bound RegistryAccessService com:
   - active_account_id();
   - is_superadmin();
   - authorize(permission, account_id=None, resource_id=None).
2. Essa porta deve ser adaptada internamente pelo host a Identity, ClientContext e AuthorizationService oficiais. Não deve aceitar role, conta, permissões ou contexto declarados pelo consumidor/cliente.
3. O host cria DomainWatcherRegistryProvider com os repositórios oficiais, HostingRegistry e essa porta, e injeta-o só em plugins allowlisted pelo respetivo PluginSource.port_keys, por exemplo domain-watcher.registry.v1.
4. O provider expõe API 1.0.0: list_account_domains(account_id), get_domain(domain_id), list_account_hosting_servers(account_id), get_domain_hosting(domain_id) e get_hosting_server(server_id). A cada chamada exige a decisão Core relevante e aplica o escopo ativo. DTOs não contêm referências administrativas.
5. Sem esta integração, os contratos Python existem como proposta; nenhum consumidor deve importar domain_watcher.* ou consultar a store diretamente. Maily, Filer e outros plugins não são alterados por esta missão.

### E. Execução de monitorização programada

Para a monitorização temporizada ser operacional, o host fornece:

| Chave | Contrato mínimo |
|---|---|
| monitor_repository | MonitorRepository de `domain_watcher/contracts.py`: monitores, resultados e estado durável, transação concorrente e retenção |
| observability ou control_targets | Três ou mais destinos HTTP(S) configurados, com hostnames distintos e controlos independentes |
| events | Outbox estruturado idempotente; pode ficar ausente durante desenvolvimento, mantendo eventos pendentes persistidos |
| scheduler | Registo de callback periódico; lease/lock entre processos, prevenção de overlap, heartbeat, retry limitado e lifecycle supervisionado |

O plugin já fornece SystemDNSResolver (Linux resolv.conf, UDP e fallback TCP, TXT/A/AAAA, CNAME, NXDOMAIN, timeout e parser limitado) e PinnedHTTPTransport (IP resolvido fixado, Host/SNI, TLS validado, redirects revalidados e limites). A composição pode substituir estes componentes por adapters compatíveis; não se deve hard-code de fornecedor DNS ou de controlos.

ControlTargetsObservability suporta pelo menos três URLs distintos fornecidos pela configuração host. Não assumir independência operacional apenas pela diferença de hostname: o operador deve escolher destinos sob operadores/redes diferentes. Maioria saudável permite observação; perda de maioria produz UNKNOWN, sem contar ausência de observação como falha do website.

O scheduler nunca corre dentro de handler HTTP nem é iniciado por thread/loop privado do plugin. MonitorEngine.run_once() permanece invocável e testável sem scheduler.

### F. Eventos e notificações

Para abrir/recuperar incidentes com entrega, o host deve fornecer events.emit(event_type, payload, idempotency_key) suportado por outbox durável. A entrega é assíncrona e não pode reverter uma transição confirmada.

Eventos de monitor:

- domain_watcher.incident.opened
- domain_watcher.incident.recovered
- domain_watcher.monitor.unknown
- domain_watcher.monitor.restored

Eventos administrativos adicionais estão listados no manual técnico. O dispatcher host resolve destinatários a partir da conta/domínio, grants Core, preferências e manutenção. Deve respeitar notifications_suppressed; não enviar avisos retroativos depois da manutenção.

Email pode ser ligado quando o serviço oficial suportar estes eventos. Push Android/iOS é futuro. Sem event sink, as transições guardam payloads estruturados pendentes; essa situação não é entrega nem notificação operacional.

## Requisitos de rede/ambiente Linux

- Resolver do sistema utilizável por leitura de /etc/resolv.conf; saída DNS e HTTP/HTTPS pública permitida ao processo isolado.
- Egress não deve conceder acesso a redes internas. O transporte rejeita IPv4/IPv6 privado, loopback, link-local, reservado e portas diferentes de 80/443, inclusive após redirect.
- Limitar timeout, redirects, corpo, concorrência e frequência; scheduler deve serializar/capar rondas.
- Controlos externos configurados e endpoint de manutenção/health não devem depender de um fornecedor único.
- Nenhuma operação SFTP/SSH, alteração de DNS, Caddy, Nginx, Proxmox ou configuração de cliente pertence ao Domain Watcher.

## Melhorias futuras, não bloqueantes para registos de domínio/alojamento

- API de eventos/service publishing de primeira classe no SDK, em substituição da configuração host-owned de plugin_ports.
- Health checks a partir de segunda localização independente e correlação externa multi-probe.
- Push Android/iOS e preferências por canal.
- Agregados de disponibilidade, relatórios históricos e recorrência de manutenção.
- Endpoints de serviço adicionais (SFTP) expostos por allowlist por consumidor; o cliente nunca pode definir destino via DNS.
- Inventário de VMs/containers e relação host físico → destino efetivo.
- UI para configurar control targets e políticas globais, caso o Core disponibilize settings declarativos editáveis.
- Automação de retenção/restore e painel de estado dos workers.

## Estado de cada capacidade nesta branch

| Capacidade | Implementação no plugin | Dependência Core/ambiente |
|---|---|---|
| Domain Registry / TXT | Serviços, rotas e resolver real | domain_repository, account_directory, identidade/contexto; resolver do SO no Linux |
| Hosting Registry | Modelo, serviço, rotas admin, DTO redigido e histórico | hosting_repository, diretório Core e grants |
| Provider inter-plugin | API v1 e autorização request-bound definidos | Core tem de fornecer RegistryAccessService e injetar provider por port key |
| HTTP/HTTPS | Runner e transport pinned | Egress público restrito, DNS e store; sem acesso interno |
| Falsos incidentes | Control evaluator e máquina UNKNOWN | Configurar ≥3 controlos independentes e store durável |
| Scheduler | Interface e callback idempotente | Scheduler oficial/worker supervisionado |
| Eventos/notificações | Payloads e fila pendente estruturados | Outbox/dispatcher Atlas; email ainda por validar, mobile futuro |
| Persistência/retensão | Portas e transações exigidas | Adapter oficial ainda não fornecido |

Por estes motivos, a integração não deve anunciar a plataforma como operacional até Domain/Hosting Store, scheduler e outbox estarem configurados e validados no ambiente DEV. A publicação de um plugin isoladamente não satisfaz estes requisitos.
