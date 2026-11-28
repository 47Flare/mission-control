# Log Viewer — contrato host-owned v1

**Compatibilidade:** Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1,
Administrative Read Context v1 e Plugin Audit v1.0 (MC-LOGS-02).

## O que já existe no Core

- `core.account_directory.for_plugin("log-viewer", permissions).list_active()`
  devolve apenas contas ativas `{id, name}` ao Superadmin autorizado por
  `admin:accounts:view`.
- `core.account_context(account_id)` resolve e revalida em cada pedido o
  contexto da conta selecionada pelo Superadmin.
- `context.resources.discover/get/related(..., context=account_context)` aplica
  autorização, conta, estado ativo e os scopes do host no Resource Registry.
- `core.service_entitlements.limits_for_service(..., context=...)` revalida a
  associação e os limites por conta.
- `context.services.audit.emit(...)` é plugin-scoped pelo Core, atribui fonte,
  ator, conta e correlação no servidor e grava no sink existente. A Central
  read-only é `/dashboard/admin/logs-audit`.

Estas capacidades são genéricas. Não dependem de chamadas ao Servers Manager,
SFTP Manager ou outro plugin. O identificador da relação pública usada neste
adapter é `servers-manager.server.hosts_hosting`; o Core confirma essa relação
no Registry e o Servers Manager não é importado nem chamado.

## Capacidade nova

O host compõe `plugin_ports["log-viewer"]` apenas para a distribuição aprovada
`log-viewer`. A chave deve estar explicitamente em `PluginSource.port_keys`.
`for_plugin()` recusa qualquer outro plugin e entrega apenas:

```python
ports = context.services.plugin_ports["log-viewer"]
ports.source_registry.sources_for_resource(hosting_resource)
ports.agent.read_page(
    resource_id=hosting_id, source_id=source_id,
    cursor=opaque_cursor, max_lines=100,
    max_bytes=256 * 1024, max_history_days=30,
    account_context=selected_context,  # obrigatório para Superadmin
)
```

Para clientes, o Core deriva o contexto da sessão. Um contexto opcional só é
aceite se for igual ao contexto ativo. Para Superadmin, o plugin tem de mostrar
o seletor com `core.account_directory.list_active()`, resolver a seleção com
`core.account_context(id)` e passar o objeto devolvido em cada leitura. Nunca
aceitar `account_id` como prova, persistir contexto ou simular sessão cliente.

O adapter revalida a identidade e a conta; lê o alojamento e servidor ativos
com `context.resources`; exige que ambos pertençam à conta; confirma a relação
ativa `servers-manager.server.hosts_hosting`; revalida entitlement
`log-viewer.logs`/`log-viewer:view`; e só então envia o pedido remoto.

## Configuração host-owned

Ficheiro privado `${ATLAS_INSTANCE_ROOT}/log-viewer-host.json`, regular, sem
symlink, propriedade do serviço Core e mode `0600`:

```json
{
  "format": 1,
  "agents": [{
    "id": "edge-a",
    "endpoint": "https://10.50.0.101:9444",
    "ca_file": "/etc/47flare/log-reader/agent-ca.pem",
    "client_certificate": "/etc/47flare/log-reader/core-client.pem",
    "client_private_key": "/etc/47flare/log-reader/core-client.key"
  }],
  "sources": [{
    "id": "hosting-a-access",
    "account_id": "<conta atribuída pelo Core>",
    "resource_id": "<ID Registry do alojamento>",
    "server_resource_id": "<ID Registry do servidor>",
    "agent_id": "edge-a",
    "kind": "access",
    "server": "nginx",
    "label": "Access log",
    "status": "active"
  }]
}
```

O exemplo é ilustrativo, não é configuração pronta. Fontes não aceitam caminho,
ficheiro, comando, shell, endpoint ou certificados. A administração escolhe IDs
de fonte opacos e associa-os a recursos e agente. A configuração do agente
remoto, fora deste ficheiro, mantém os caminhos físicos e autoriza exatamente
os pares conta/recurso/fonte. IDs duplicados por recurso são recusados.

Certificados/CA são ficheiros regulares protegidos; a chave de cliente tem de
pertencer ao serviço e não ser legível por grupo/outros. O Core usa HTTPS,
verificação de CA e hostname, mTLS, POST apenas para o path fixo
`/v1/logs/read`, sem redirects, timeout limitado e resposta JSON limitada a
256 KiB. O cliente HTTP ignora variáveis de proxy do ambiente e liga ao endpoint
host-owned diretamente. O Core não executa SSH, shell, comandos nem constrói
paths.

## Protocolo Core → agente

Pedido JSON autenticado por mTLS:

```json
{
  "account_id": "...",
  "resource_id": "...",
  "server_resource_id": "...",
  "source_id": "...",
  "cursor": null,
  "max_lines": 100,
  "max_bytes": 262144,
  "max_history_days": 30
}
```

O agente valida de novo a identidade mTLS e o binding completo contra a sua
configuração local; resolve o source ID para um conjunto fixo de ficheiros
permitidos; só lê; limita idade, linhas e bytes; mantém cursor opaco; e responde
apenas com:

```json
{"entries":[{"timestamp":"...","severity":"info",
 "status_code":200,"message":"..."}],
 "next_cursor":null,"has_more":false}
```

O agente rejeita propriedades desconhecidas, IDs/bindings divergentes, paths,
comandos, métodos diferentes e tentativas de escrita. O cliente nunca recebe
certificados, endpoint de controlo, caminho de ficheiro ou credenciais mTLS.
O Core recusa redirects, status diferente de 200, JSON não conforme, páginas
acima dos limites e falhas de TLS/upstream; não regista corpos nem exceções.

## Auditoria MC-LOGS-02

O plugin deve usar o SDK `context.services.audit.emit("log.read", fields)` com
categoria `operations`, resultado `success`/`denied`/`unavailable`, metadata
allowlisted (`feature`, `resource_type`, `operation`, `count`, `bytes`). Nunca
incluir linhas, IDs brutos, query, URL, cursor, token, headers ou texto de
exceção. A consulta só é devolvida depois de auditoria durável bem-sucedida.
Os eventos são consultáveis na Central existente; não se cria DB nem rota de
auditoria própria.

## Aprovação host e manifesto do plugin

Antes da composição, a distribuição do plugin tem de declarar o serviço
`log-viewer.logs`, permissões `log-viewer:view` e `log-viewer:download`, tipo
Registry `hosting`, e port keys `log-viewer`, `core.account_context`,
`core.account_directory`, `core.service_entitlements`. O host aprova esses
port keys, tipo `hosting`, associação do serviço, grants e limites
`max_lines`/`history_days`. Export continua separado e só pode ser ligado se
`log-viewer:download` e `max_export_lines` estiverem aprovados.

O bundle host-owned está disponível sob a única chave `plugin_ports["log-viewer"]`
e fornece os atributos `agent` e `source_registry`. O host compõe a vista de
servidores exclusivamente para verificar a relação Registry; não a expõe ao
plugin nem importa o Servers Manager. O plugin deve adicionar o serviço
`log-viewer.logs` ao manifesto, porque a versão local inicial ainda não o
declara; sem esse serviço a leitura falha fechada por entitlement. O seletor
Superadmin também ainda tem de ser concluído no plugin: listar contas ativas,
resolver cada seleção pelo Core e passar o contexto validado à leitura.

A leitura remota não está disponível sem o ficheiro host-owned e agente mTLS
operacional. Este contrato não declara um agente real instalado, nem ativa o
plugin ou altera o catálogo privado.
