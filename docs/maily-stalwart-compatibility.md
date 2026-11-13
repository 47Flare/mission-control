# Maily: compatibilidade Stalwart e contratos Core

Verificação documental iniciada em 13-11-2026. A versão estável mais recente
publicada no repositório oficial consultado é **Stalwart 1.1.0**, lançada em
09-11-2026. A API de gestão documentada para a série 1.x é JMAP em `/jmap/`,
com capacidade `urn:stalwart:jmap`; os antigos endpoints `/api/principal` e
`/api/dns/records/...` não são a interface documentada atual.

## Compatibilidade e edição gratuita

| Capacidade | API documentada | Edição gratuita | Estado Maily |
|---|---|---|---|
| Descoberta e autenticação administrativa | `GET /jmap/session`, bearer API key ou OAuth access token | Sim | Implementada no adaptador de leitura; precisa de ensaio em servidor 1.x |
| Domínios | `x:Domain/query`, `x:Domain/get`, `x:Domain/set` | Sim, salvo campos marcados Enterprise | Leitura por JMAP implementada; escrita ainda bloqueada |
| Contas e quotas | `x:Account/query`, `x:Account/get`, `x:Account/set`; `quotas.maxDiskQuota`, `usedDiskQuota` | Sim | Leitura de conta/quota implementada; criação e alteração pendentes |
| Suspensão | Actualizar permissões para desativar `authenticate` | Sim | Leitura do estado; escrita pendente |
| Aliases | `Account.aliases` | Sim | Leitura incluída; mutações pendentes |
| Mailing lists | `x:MailingList/*` | Sim | Não implementado |
| Estado básico | `/healthz/live`, `/healthz/ready`; sessão JMAP | Sim | Não ligado à UI ainda |
| Zona DNS proposta pelo servidor | Campo `Domain.dnsZoneFile` | Sim | Adaptador expõe o texto da zona, sem o apresentar como DNS publicado/verificado |
| Logs | JMAP `Log` se houver tracer de log configurado | Sim | Não implementado |
| Métricas e histórico de entrega armazenados | `Metric` e `Trace` / stores de telemetria | Enterprise | Excluído do MVP gratuito |
| Tenants e isolamento nativo multi-tenant | objetos/permissões `Tenant` | Enterprise | Excluído; o isolamento entre clientes continua a ser responsabilidade e bloqueio do Core/Maily |
| SCIM | `/scim/v2/` | Enterprise | Excluído |

Uma API key é um segredo bearer `API_...` e herda as permissões do dono,
podendo ser restringida. O privilégio mínimo deve ser configurado no Stalwart;
Maily nunca deve apresentar nem registar a chave. Uma credencial sem
`sysDomainQuery/Get` ou `sysAccountQuery/Get` não é uma ligação administrativa
válida para as vistas correspondentes.

Não se deve inferir a edição/licença apenas das capacidades JMAP anunciadas.
Campos e operações marcados Enterprise devem continuar ausentes do MVP, ainda
que a resposta do servidor inclua extensões futuras.

## Laboratório e produção

O estado conhecido anteriormente para CT 202 era 0.16.27 e para CT 200 era
0.15.5. Não foi possível confirmar de forma independente o estado actual dos
containers nesta sessão, e não foi feita qualquer ligação a CT 200 ou CT 202.
Como o Stalwart 1.0.0 introduziu um novo layout de base de dados que **não**
permite atualização em linha desde 0.16.x, o laboratório 0.16.27 não valida a
compatibilidade 1.1.0. É necessária uma instância descartável 1.1.0 para
testes de escrita e uma estratégia de migração separada; CT 200 permanece fora
do âmbito.

Os testes adicionados usam respostas JMAP artificiais e confirmam serialização,
projeção de campos, paginação e falha fechada. Não são testes de rede nem
validam o comportamento de um servidor Stalwart real.

## Core e integração declarativa

O checkout Maily entrega `CorePlugin` com registo staged, permissões por
blueprint e navegação PT/EN. Foi consultado o contrato normativo na worktree
Atlas `atlas-core2-consolidation` (commit `f81eeab`):
`docs/core/PLUGIN_CONTRACT_V1.md`, contrato 1.0 para Core API 1.1.0, e
`docs/atlas-core-administration.md`. O `PLUGIN_AGENT_START_HERE.md` pedido na
missão não existe nesse checkout nem no checkout Maily consultado. A referência
deverá continuar a ser o contrato normativo e as interfaces públicas do Core.

O contrato já fornece `CoreConfig`, `SecretProvider`, `AuditSink`, autorização,
contexto de cliente/alojamento, `PluginContext`, `plugin_ports` genérico e
schemas tipados de configuração que a administração Core pode apresentar. O
manifesto Maily 1.3.0 declara URL, chave secreta e diagnóstico de ligação; isso
não liga automaticamente os valores persistidos ao runtime do plugin. A
composição host-owned tem de injectar no `CoreConfig` os valores não secretos e
um `SecretProvider` com namespace Maily. `CorePluginSettingsPort` dá ao plugin
acesso apenas a settings de utilizador/conta; não é uma porta de leitura de
settings globais do plugin. O campo `ai_actions` é apenas declarativo e não
executa ações nem existe um broker de ações Kiki descrito no contrato.

Lacunas a encaminhar para Atlas (genéricas para plugins que integram serviços
externos):

1. Porta genérica de inventário/associação de endpoints de serviços externos,
   com autorização de criação, resolução no backend e política SSRF/egress.
   O Maily ainda permite apenas um endpoint configurado; a allowlist actual
   limita-se aos hosts conhecidos do 47Flare.
2. Porta de runtime para leitura dos settings globais de um plugin e dos seus
   segredos namespaced após gravação pela UI Core, sem permitir que o plugin
   escolha IDs de scope ou leia segredos de outro plugin.
3. Resolver host-owned registável para `email_domain`, para que associação de
   serviço `email` e grants `email:view`/`email:manage` possam ser delimitados a
   domínios e validados pelo Core em cada pedido. Hoje a associação de domínio
   continua no port de alojamento Maily; por isso Maily declara o service type
   `email`, mas ainda não declara service entitlements que o Core não consiga
   resolver.
4. Contrato genérico de descoberta e invocação de ações de plugins por
   assistentes, com permissionamento, escopo de cliente, confirmação de ações
   destrutivas e auditoria.
5. Serviço/adapter Core para a composição e exposição versionada de APIs
   públicas entre plugins, sem imports cruzados.

O Maily mantém as escritas reais bloqueadas até adaptar as mutações JMAP 1.x,
ensaiá-las numa instância descartável 1.1.0 e reconciliar as credenciais com o
journal transacional actual. O transporte antigo `/api/principal` de
`stalwart_write.py` não é compatível com a API corrente e não pode ser activado.

## Fontes primárias consultadas

- [Releases oficiais Stalwart](https://github.com/stalwartlabs/stalwart/releases)
- [Visão geral da API de gestão](https://www.stalw.art/docs/management/)
- [API HTTP e endpoints](https://www.stalw.art/docs/http/)
- [Sessão e JMAP](https://www.stalw.art/docs/http/jmap/)
- [Referência JMAP de Account](https://www.stalw.art/docs/ref/object/account/)
- [Referência JMAP de Domain](https://www.stalw.art/docs/ref/object/domain/)
- [Referência JMAP de MailingList](https://www.stalw.art/docs/ref/object/mailing-list/)
- [API keys](https://www.stalw.art/docs/auth/authentication/api-key/)
- [Permissões](https://www.stalw.art/docs/auth/authorization/permissions/)
- [Telemetria armazenada](https://www.stalw.art/docs/telemetry/management/)
- [Tenants](https://www.stalw.art/docs/auth/authorization/tenants/)
- [Guia de actualização](https://www.stalw.art/docs/install/upgrade/)
- [Migração de 0.16 para 1.x](https://www.stalw.art/docs/migration/upgrade-0-16/)
