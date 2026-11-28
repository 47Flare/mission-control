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
256 KiB. O endpoint tem de usar IP privado/loopback/link-local ou nome no
sufixo reservado `.internal`; a configuração Core recusa endereços públicos.
O cliente HTTP ignora variáveis de proxy do ambiente e liga ao endpoint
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

A leitura no Dashboard continua indisponível sem o ficheiro host-owned e sem o
plugin aprovado/instalado. Em 2026-11-28 foi instalado no CT 47001 um Log Agent
de laboratório em `10.50.0.101:9445`, exclusivamente mTLS, com duas fontes
dedicadas sintéticas. Não existe configuração Core para fontes de alojamentos
reais, o plugin Log Viewer não está instalado/aplicado e nenhuma fonte de
cliente foi adicionada. O serviço não usa Caddy/Nginx nem abre uma rota pública.

## Log Agent v1 — implementação de referência

O executável de referência está em `log_agent.py`; a unidade endurecida para
Linux está em `deploy/log-agent/47flare-log-agent.service`. Usa apenas a
biblioteca padrão, escuta num endereço privado/loopback configurado e aceita
unicamente `POST /v1/logs/read`. A configuração e a chave podem ser propriedade
de root e legíveis apenas pelo grupo dedicado do serviço (`0440`), sem escrita
por esse grupo; o loader também aceita o modo legado de ficheiro privado
pertencente ao UID do serviço. O processo corre como `47flare-log-agent`, sem
capabilities. Código, configuração, certificados e fontes devem ser
root-owned e não graváveis pelo serviço; as fontes são abertas apenas para
leitura. O systemd impõe limites de CPU, memória, tarefas e descritores.

No CT de laboratório partilhado, namespaces/mount sandbox do systemd falham no
LXC antes de iniciar o processo. Por isso a unidade não ativa `PrivateTmp` ou
`ProtectSystem`; o isolamento de escrita baseia-se nas permissões DAC acima e
na identidade não privilegiada, sem alterar o perfil do container.

A camada TLS exige TLS 1.2 ou superior, certificado de cliente válido pela CA
privada e fingerprint SHA-256 do certificado presente numa allowlist local. O
pedido volta a ser limitado à associação exata `{account_id, resource_id,
server_resource_id, source_id}` da configuração do agente. O cliente não pode
enviar caminho, nome de ficheiro, host, comando ou diretiva de leitura. Todos
os métodos além do POST fixo são recusados; framing com Content-Length
duplicado, Transfer-Encoding, body excessivo, campos inesperados e limites
inválidos são recusados.

Cada fonte resolve para um único caminho relativo sob uma raiz configurada pelo
operador. No Linux, o leitor usa `openat` com `O_NOFOLLOW` em cada componente,
recusa ficheiros que não sejam regulares e recusa atravessar para outro
filesystem. Não segue symlinks. A rotação é enumerada por sufixos exatos
`.N`/`.N.gz`, sem glob. Cada página limita linhas, bytes lidos/devolvidos,
antiguidade e tempo entre operações de leitura; cursores aleatórios são
one-shot, ligados ao fingerprint, binding e versão da fonte, expiram em 10
minutos e são fechados quando a fonte é desativada. Há no máximo quatro
cursores simultâneos. O serviço deve usar roots em armazenamento local; NFS,
CIFS e mounts controlados por cliente não são fontes aprovadas.

### Isolamento em logs agregados

`isolation.mode` tem duas formas aceites:

- `dedicated`: a fonte física só contém o alojamento/site associado.
- `json_field`: para um log JSON partilhado, a configuração fixa um campo
  estruturado (por exemplo `vhost`/`host`) e o valor exato do tenant; registos
  sem esse campo/valor são descartados antes da resposta.

Um access/error log agregado em texto comum, sem marcador inequívoco de tenant,
não pode ser configurado nem consultado por este agente. O operador tem de
criar uma fonte separada por site ou disponibilizar um stream JSON com campo de
tenant estável. O isolamento é aplicado pelo agente mesmo quando os pedidos
vêm do Core; esconder opções na interface não participa nesta decisão.

O parser reconhece timestamp ISO/Caddy, Apache access/error, Nginx error e
PHP-FPM. A resposta só expõe timestamp, severidade normalizada, status HTTP e
mensagem limitada; não devolve o registo JSON bruto. Mensagens removem
credenciais comuns, bearer/basic auth, queries de URL, emails, endereços IP e
caminhos absolutos de sistema. Mensagens estruturadas sem campo de mensagem
seguro são representadas por `[structured log entry]`. A configuração do host
deve manter os nós Linux sincronizados em UTC; formatos sem fuso são
interpretados como UTC.

### Configuração local do agente

Modelo ilustrativo (não é configuração operacional nem contém caminhos reais):

```json
{
  "format": 1,
  "listener": {
    "host": "10.50.0.101", "port": 9444,
    "certificate": "/etc/47flare/log-agent/server.pem",
    "private_key": "/etc/47flare/log-agent/server.key",
    "client_ca": "/etc/47flare/log-agent/core-client-ca.pem"
  },
  "client_fingerprints": ["<sha256-do-certificado-cliente-core>"],
  "log_roots": {"site-logs": "/var/log/47flare/sites"},
  "sources": [{
    "id": "synthetic-a-error", "account_id": "<account-A>",
    "resource_id": "<hosting-A>", "server_resource_id": "<server>",
    "kind": "error", "server": "nginx", "root_id": "site-logs",
    "relative_path": "synthetic-a/error.log", "rotation_count": 4,
    "compressed_rotations": true,
    "isolation": {"mode": "dedicated"}, "status": "active"
  }]
}
```

Os placeholders tornam este exemplo não executável e têm de ser substituídos
por associações sintéticas conhecidas. Nunca conceder ao serviço leitura de
`/var/log` inteiro ou do grupo global `adm`. Criar diretórios e ACLs de leitura
apenas para as fontes explicitamente aprovadas. Certificado, chave, CA, roots e
bindings são preparados host-owned fora do Git.

### Estado desta entrega

O contrato Core v1 já estava implementado em `core/log_viewer_host.py` e
integrado no composition root. Os testes host adapter confirmam leitura mTLS
fixa, contexto Superadmin revalidado, entitlement, relação Registry e recusa
A/B. Esta missão acrescenta o serviço remoto de referência e testes de
protocolo, TLS/mTLS e isolamento sintético; não instala o daemon, não cria
certificados operacionais, não aprova a distribuição no catálogo ativo nem
ativa o plugin. É necessário concluir esses passos com IDs de recursos
sintéticos reais e uma fonte de logs sintética dedicada no host de laboratório.

Antes de ativar o plugin, o Log Viewer tem de passar o contexto administrativo
validado em cada leitura: `reader.read_page(..., account_context=account_context)`.
O adapter Core rejeita corretamente uma leitura Superadmin sem esse objeto.
