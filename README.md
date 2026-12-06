# VHost Manager — Discovery Engine

Pacote do plugin `vhost-manager` 0.1.0, compatível com Plugin Contract v1.0 / Core API 1.1.0 e Resource Registry v1. Esta versão fornece descoberta local, apenas de leitura. Não implementa SSH, escrita de configuração, importação de propriedade, criação de recursos no Registry ou publicação de dashboard.

## Ação protocol-neutral para assistentes/MCP

O manifesto declara `vhost-manager.discover_configuration`, capability `vhost-manager:discover`, escopo `resource` e tipo `server`, efeito `read`, risco `medium` e sem confirmação interativa. A ação está registada no handler do plugin através de `context.register_assistant_action`; o broker Core revalida identidade, conta, capability e recurso em cada invocação. A chave de idempotência é exigida pelo broker, mas não representa deduplicação de leitura nem ledger durável. O broker emite eventos de tentativa/resultado com pseudónimos fornecidos pelo host; o handler também emite eventos de leitura pelo sink scoped do plugin, com `resource_type` e digest SHA-256 domain-separated do ID opaco, nunca o ID em claro. A durabilidade e retenção dependem do sink host. O digest é estável e não keyed; não substitui um pseudonimizador HMAC host-owned se a política exigir resistência a enumeração.

Esta é uma declaração no contrato experimental `assistant_actions`, que pode ser transportada por MCP ou outra integração. Não implementa transporte MCP, endpoint HTTP, aprovação host, disponibilidade de pacote/serviço, confirmation store persistente ou integração com um modelo. Não declarar a ação ativa até o host aprovar `discover_configuration` e configurar a disponibilidade, `resource_read_types=("server",)`, `port_keys=("vhost-manager.snapshot-provider",)` e o provider autorizado. A associação do serviço de negócio não foi declarada porque ainda não existe serviço/catálogo VHost operacional acordado.

O handler exige o `services.assistant_action_context` scoped e host-minted, verifica identidade, conta, capability, referências ao recurso e autorização Core antes de aceder ao Registry/provider; repete a autorização após a leitura e descarta a resposta se o acesso tiver sido revogado durante a chamada. Consulta também `context.resources.get(..., permission="vhost-manager:discover")` antes de usar a porta. O provider host-owned deve mapear o ID opaco do recurso Core para o servidor e devolver apenas snapshots limitados, autorizados e coerentes com o ID/formato pedido. O contrato não aceita caminhos, endereços, comandos, contas ou IDs de ator como parâmetros. A resposta omite caminhos de configuração/proveniência e texto bruto; contém observações estruturadas, destinos upstream e códigos de diagnóstico sanitizados. A ação não confirma estado de serviço, acessibilidade, ownership do website ou autorização do hostname.

A integração com `PluginActionContext` depende do candidate Core local `mcp-plugin-action-context` (API experimental; branch/commit não publicados). A suite isolada usa contexto sintético. Isto não constitui aprovação host nem ativação: o action ID, a política service-less e os campos de configuração/upstream ainda requerem revisão do Atlas; manter `approved_assistant_actions`, `service_less_assistant_actions` e runtime desativados até essa revisão.

Não há ações mutáveis declaradas. Operações futuras de escrita terão IDs, capabilities e handlers separados, revalidação da autorização imediatamente antes do efeito, confirmação one-shot ligada ao recurso/parâmetros/chave e idempotência durável partilhada pelo host; o broker atual não fornece um ledger durável e a API de confirmação não tem endpoint operacional.

## Inventário de operações MCP e garantias atuais

| Capacidade | Estado/handler | Permission e escopo | Efeitos/garantias |
|---|---|---|---|
| Analisar configuração de um servidor | Implementada: `discover_configuration` → `DiscoveryEngine` → provider de snapshots | `vhost-manager:discover`; recurso Core ativo do tipo `server`, conta resolvida pelo Core | Apenas leitura. Exige chave de idempotência sintática do broker, mas repetição volta a executar a leitura. Sem confirmação, persistência ou escrita. |
| Listar websites geridos | Não implementada | Sem permission/escopo para website | Não existe armazenamento ou entidade autoritativa de website neste plugin. |
| Criar/editar/eliminar website ou virtual host | Não implementada | Sem capability de escrita | Sem efeito destrutivo implementado; não há handler, confirmação, ledger de idempotência ou outbox. |
| Associar/desassociar website a domínio, cliente ou serviço | Não implementada | Sem capability ou relação pública | Não atribui ownership a partir de hostname nem altera associações do Core/Domainer/Servers Manager. |

A permission declarada não concede grants. O Core decide autenticação, grant individual, entitlement do pacote, estado do plugin e autorização por recurso; o host também tem de aprovar `discover_configuration`, permitir a leitura de `server`, fornecer o snapshot provider e aprovar disponibilidade do serviço/pacote. `services` continua vazio porque não há serviço de negócio VHost registado. Fora do núcleo broker/permission, a chave de idempotência não é consumida pelo handler. A leitura falha antes do provider se o contexto/action approval, autorização scoped, recurso ativo ou sink de auditoria estiver ausente; a autorização é repetida depois da leitura e a resposta é descartada se for revogada. A ativação continua bloqueada até a política de pseudonimização e o digest estável do recurso serem aceites pelo Atlas.

Não existe fluxo de escrita neste branch, logo atomicidade transacional e outbox não são garantias aplicáveis nem implementadas. Antes de qualquer ação mutável futura, o Core/Atlas e o VHost Manager terão de definir um armazenamento canónico, autorização renovada imediatamente antes do efeito, confirmação one-shot, idempotência durável/concorrência, auditoria pseudonimizada do recurso e política de eventos/outbox atómica. Não inferir que o broker experimental atual fornece estas garantias.

## Estrutura

- `vhost_manager/models.py`: DTOs imutáveis para snapshots, observações, relações e diagnósticos.
- `vhost_manager/snapshot.py`: validação de tamanho/caminhos e expansão de includes apenas sobre ficheiros fornecidos pelo provider.
- `vhost_manager/parsers/`: subconjuntos de configuração Caddyfile, Nginx, Apache e PHP-FPM.
- `vhost_manager/discovery.py`: fingerprints determinísticos e resolução conservadora de relações.
- `vhost_manager/manifest.json`: manifesto compatível. Declara Resource Registry v1 sem tipos/relações públicas, evitando competir com o recurso `site` existente no Servers Manager.
- `vhost_manager_tests/fixtures/`: fixtures sintéticas sanitizadas, inspiradas na topologia observada Caddy → Nginx → PHP-FPM; não foi copiada configuração de clientes.

## Fronteira do Snapshot Provider

`SnapshotProvider.read_snapshot(server_ref, config_format) -> ConfigSnapshot` é um protocolo read-only que o host deverá implementar. O motor não aceita caminhos como argumento e não abre ficheiros ou sockets. O provider deverá autenticar e autorizar o servidor antes da leitura; devolver um snapshot imutável, completo e limitado; resolver caminhos dentro de raízes aprovadas pelo host sem seguir symlinks; identificar origem, snapshot e instante; e incluir todos os ficheiros que os includes referenciados podem alcançar. O parser expande includes apenas contra esse mapeamento. Caminhos fornecidos no pedido, execução de comandos e credenciais da origem estão fora deste contrato.

DTO proposto para o host: `snapshot_id`, `server_ref`, `provider_id`, `format`, `captured_at` e um tuplo de registos `(caminho_absoluto_canónico, conteúdo UTF-8)`. Um futuro transporte deverá usar allowlist de operações, raízes fixas, limites de bytes/ficheiros/profundidade/tempo, autorização no servidor, auditoria, identidade atómica do snapshot e uma resposta sem segredos. Este pacote não implementa esse provider operacional.

## Observações normalizadas

O motor devolve instâncias de servidores web observadas, virtual hosts, hostnames, listeners, roots/aliases, upstreams, pools PHP-FPM, relações resolvidas, fingerprint SHA-256 da configuração, proveniência por ficheiro e códigos de diagnóstico fixos. TLS é representado apenas como configurado/não configurado e por um marcador do tipo de origem; caminhos e conteúdo de certificados/chaves não são devolvidos. `service_state` é `unknown`: a configuração analisada não prova que o serviço está ativo. Não são produzidas entidades de websites ou de propriedade; observações de hostnames não provam titularidade, acessibilidade ou autoridade de gestão.

## Cobertura e limites dos parsers

- **Caddy:** endereços de sites, hostnames/wildcards, listeners, imports de globs absolutos fornecidos pelo snapshot, `reverse_proxy`, `root`, `file_server`, `redir`, `tls` e contextos comuns `route`/`handle`/matcher nomeado. Não interpreta JSON da Caddy Admin API nem certificados. Snippets dinâmicos, semântica complexa de matchers, transports, placeholders e diretivas menos comuns ficam condicionais ou por resolver.
- **Nginx:** blocos `http`/`server`, `server_name`, `listen`, `root`, `alias`, `location`, `proxy_pass`, `fastcgi_pass`, `return`, grupos upstream e includes. `stream`, routing com variáveis, maps, semântica de rewrite, herança e a gramática completa do Nginx não são avaliados integralmente.
- **Apache:** `VirtualHost`, `ServerName`, `ServerAlias`, `DocumentRoot`, `ProxyPass`, `SetHandler` FastCGI, `Listen`, redirects básicos, presença de TLS e includes absolutos. Expansão de macros, semântica rewrite/condições, `.htaccess`, comportamento de módulos e gramática Apache completa não são suportados.
- **PHP-FPM:** pool, versão inferida do caminho do ficheiro do pool ou listener, `listen`, utilizador/grupo de processo e uma allowlist restrita de limites. A versão CLI nunca é usada. `env[]`, palavras-passe e diretivas não aprovadas são descartadas.

Os parsers não prometem interpretação completa. Sintaxe inválida, includes em falta, upstreams por resolver, valores dinâmicos/não suportados e ciclos prováveis geram diagnósticos fixos ou relações inconclusivas. Nunca devolvem texto bruto de diretivas, credenciais, variáveis de ambiente, caminhos de chaves de certificados ou detalhes de exceções do parser. Caminhos de document root são dados de configuração observados e exigiriam autorização do provider antes de qualquer apresentação futura.

A branch local do SSL Manager 0.1.0 contém `CaddyAdapter.discover_config()`, um parser puro para JSON limitado da Caddy Admin API. Identifica host matchers e TLS automation subjects, não rotas Caddyfile, listeners, roots ou upstreams. O código é privado desse plugin e não existe contrato de parser partilhado, por isso este pacote não o importa. A extração de um contrato público revisto com o SSL Manager fica como dependência de coordenação; descoberta de certificados está fora desta missão.

## Proposta para a transição do recurso `site`

Não são migrados nem reescritos recursos `site` existentes. Até o Atlas decidir a semântica de propriedade, este plugin não declara tipo público de website/site nem guarda website autoritativo ou atribuição a clientes. O grafo de descoberta é apenas um DTO de observações. Coordenação proposta: (1) Atlas documenta a identidade, propriedade e consumidores do `site` existente no Servers Manager; (2) Atlas escolhe um tipo/canonical owner e uma estratégia de mapping estável; (3) Servers Manager e VHost Manager definem janela de compatibilidade e migração/reconciliação com verificações explícitas de conta e auditoria; (4) consumidores migram por relação/alias aprovado e o tipo antigo só é retirado após inventário dos consumidores. Sem tipo público `site` duplicado ou inferência de propriedade por hostname.

## Validação

Executar a suite nova a partir desta pasta:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
& 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' -m unittest discover -s vhost_manager_tests -p 'test_*.py'
```

Os testes usam apenas fixtures sintéticas e um provider falso. Validação de snapshots DEV reais, instalação/ativação, build de wheel e publicação estão fora do âmbito.

Para repetir o vertical com o contrato Core `AssistantActionContext` v1, usar um checkout Core v1 com as dependências Flask/Werkzeug instaladas:

```powershell
& 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' vhost_manager_tests/run_assistant_action_v1_vertical.py --core-root 'C:\caminho\para\checkout-core-v1'
```

O vertical compõe `PluginManager` e broker, e valida leitura sanitizada, digest de auditoria, negação, revogação em voo, falha do sink e ação sem allowlist. O host approval é sintético e não ativa a ação em nenhum runtime.
