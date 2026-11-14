# Domain Watcher — requisitos do Core e do Registry

## Referência verificada DW-06

Após o restart de instalação, Core e `47flare-core-plugin-worker.service` apontam ambos para `/opt/47flare-core-standalone/releases/atlas-plugin-infrastructure-1fd3e57/app`. O source define `CORE_API_VERSION = 1.1.0`. O documento normativo instalado descreve armazenamento e scheduler como APIs host e periodic tasks como extensão candidata v1; `feature/atlas-resource-registry` em `b4f8953` não é a tree atual do DEV. O Core não foi alterado nesta missão.

A release disponibiliza `core.plugin_storage` (incluindo `migrate()`), `core.account_context`, `core.account_directory.list_active()`, Resource Registry `resolve_service_id`/`context.resources` e `context.register_periodic_task`. O worker supervisionado está ativo. O pacote `47flare-domain-watcher 0.1.1` está instalado, aprovado no catálogo e descoberto pelo loader com estado `disabled`; o manifesto declara `probe` a cada 60 s. Não há ativação, store inicializada ou ciclos reais. O publisher/outbox oficial de eventos existe, mas não há dispatcher/consumidores nem entrega a destinatários.

## Responsabilidade

O Domain Watcher gere domínios, associação domínio-conta, prova TXT, monitores HTTP/HTTPS, estados/incidentes, preferências e manutenção. Não gere servidores, alojamentos, diretórios, bases de dados ou hierarquia de infraestrutura. A ausência do Servers Manager não deve impedir a gestão local de domínios.

## Contratos obrigatórios — disponíveis

- Persistência por `core.plugin_storage`, handle isolado por plugin. Adapter usa `connect()` e `transaction(mode="IMMEDIATE")`; as migrations são executadas em `initialize`. Dados incluem domínios, contas, hashes/expiração de desafios, monitores, estados, resultados, incidentes, preferências, manutenção, IDs de relações e outbox. SQLite privada fica como fallback explicitamente configurado para compatibilidade DEV; nunca usar simultaneamente nem aceder diretamente a ficheiros/tabelas internos do Core.
- `core.account_context(account_id)` para resolução contextual/autorizada de contas; `core.account_directory.list_active()` para diretório. O adapter valida autorização e falha fechado. O serviço do provider é resolvido por `context.resources.resolve_service_id`; o browser nunca envia `service_id`.
- Resource Registry v1: publicar apenas `domain`, relação `domain-watcher.domain.hosted_on` para tipo `hosting`; leitura/associação dependem das allowlists de scopes do host. O Registry não é base operacional nem provisiona associação conta-serviço.

## Contratos obrigatórios — ainda em falta

| Capacidade | Necessário para operação | Estado |
|---|---|---|
| Scheduler/supervisor | `periodic_tasks` no manifesto + `context.register_periodic_task`; worker host separado, claims idempotentes, sem sobreposição, timeout, recuperação, shutdown e health | Infraestrutura/worker ativos; integração Domain Watcher ainda não validada em runtime |
| Dispatcher | Consumo do outbox com ack/retry, idempotency key, backoff/dead-letter e resolução autorizada de destinatários | Publisher/outbox oficial existe; dispatcher/consumidores e entrega não existem |
| Política de entrega | Aplicar preferências de utilizador e conta, associação ao monitor/domínio e supressão de janelas de manutenção | O plugin produz eventos/flags; entrega depende do dispatcher |
| Persistência operacional | Confirmar no host migrations, transações, backup/restore, retenção e recuperação no storage instalado | Wheel instalada mas desativada; migration/reabertura ainda não executadas no host |

O worker oficial corre como processo separado, exclui ciclos sobrepostos e executa callbacks declarados com timeout. O handler usa a store scoped e o engine composto pelo plugin. Não se deve apontá-lo à store privada do Core nem criar um segundo caminho de verdade.

## Resource Registry v1

O manifesto declara o tipo `domain` (`fqdn:string`) e a relação `domain-watcher.domain.hosted_on` (`domain` → `hosting`). O host precisa permitir `resource_read_types=["domain","hosting"]` e `resource_read_relations=["domain-watcher.domain.hosted_on"]` conforme a responsabilidade do consumidor. O Domainer não publica `hosting` nem consulta a base de dados de outro plugin. Uma relação só pode ser criada quando o domínio e serviço de origem e o recurso destino estiverem ativos e autorizados na mesma conta.

## Melhorias futuras — não bloqueiam gestão local

- métricas/alertas do host para retenção, backup e saúde da store;
- regiões/redes independentes para controlos de observabilidade;
- pesquisa reversa por FQDN e reconciliação autorizada de relações sem ID guardado;
- canais adicionais após o dispatcher comum ser definido.

## Estado observado

| Área | Implementação | Bloqueio externo |
|---|---|---|
| Domínios, contas e DNS TXT | Implementado; adapters e testes sintéticos | Instalação DEV não validada |
| HTTP, estados e incidentes | Implementado e testado; controlos geram `UNKNOWN` sem evidência | Egress/controlos reais do host não verificados nesta missão |
| Storage | Adapter `core.plugin_storage` com `migrate()` do host; SQLite privada é compatibilidade | Ainda sem migration/reinício de dados, pois instalação ficou desativada |
| Account Context/Directory | Adapters oficiais implementados e testados | Não exercitados numa composição ativa do plugin |
| Resource Registry | `context.resources`, manifesto `domain` e relação `hosted_on` | Scopes/associação de serviço no host devem ser aprovados |
| Scheduler | Manifesto/callback ligados ao scheduler oficial; worker systemd ativo; loader vê tarefa declarada | Plugin desativado, sem ciclo real |
| Notificações | Eventos estruturados/outbox e preferências existem | Sem dispatcher, destinatários ou entrega real |

Não declarar o plugin operacional até ativação/composição validada, persistência confirmada após reinício, ciclos supervisionados e entrega real estarem integrados.

## Instalação Atlas DEV DW-06

- Wheel `47flare_domain_watcher-0.1.1-py3-none-any.whl`, SHA-256 `1d583511d75be0dd94e3cd7d8d152bd8e81840b07d60b66e70cf831e7df09769`; hash conferido localmente, no node1 e no CT47000 antes de `pip install --no-index --no-deps`.
- Entrada acrescentada ao catálogo host-owned com `core.plugin_storage`, `core.account_context`, `core.account_directory` e scopes de leitura `hosting`/`domain-watcher.domain.hosted_on`; o JSON original foi preservado numa cópia de segurança host-side. A entrada não ativou o plugin.
- Nota para upgrades: o loader exige `module_name` igual ao módulo completo do `entry_point_value` antes de `:`. A primeira entrada foi rejeitada com `module_name=domain_watcher` embora o entry point fosse `domain_watcher.plugin:create_plugin`; a configuração corrigida usa `module_name=domain_watcher.plugin`, foi validada pelo loader e o Core arrancou. Preservar esta igualdade na geração futura do catálogo.
- Verificação oficial por `create_standalone_app`: source disponível, estado `disabled`, diagnóstico `disabled_by_configuration`. `/core/health` respondeu `200` após restart; worker systemd `active`.
- No reteste autorizado de 14-11-2026, Plugin Manager lista 0.1.1 como instalado/compatível, mas apresenta `Applied=Unknown` e `Pending`; `Enable` está desativado. O mesmo estado apareceu para outros plugins, pelo que o bloqueio é do estado de composição/aplicação do Manager, não do manifesto Domain Watcher. Restart do Core restaurou health 200, mas não corrigiu `Applied=Unknown`. A UI bloqueia a ativação pendente com estado aplicado desconhecido; não foi usada API nem store interna para contornar o Manager.
- Nenhum domínio ou monitor demo foi criado. Navegação, grants, persistência após reinício, worker Domain Watcher e publicação Registry em composição ativa continuam por validar, pois o plugin não pode ser ativado oficialmente enquanto o Manager está nesse estado.

## Validação DW-06 (local)

- Suite completa: `1.147` casos executados, `1.130` aprovados, `17` ignorados e zero falhas (`FLAREBO_LAB=1`). Inclui os testes existentes de Resource Registry, configuração e SDK, mais adapters de storage/contas e registo da tarefa declarativa simulados.
- Não é uma validação em processo do Core DEV nem prova de instalação/reinício do plugin.
