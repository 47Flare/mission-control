# 47Flare Backup Manager 1.4.0

Plugin modular para Core Plugin Contract v1.0 / Core API 1.1.0. Usa o loader verificado, lifecycle `register` / `initialize` / `shutdown`, rotas Core, políticas de permissões, CSRF do host, navegação PT/EN, configuração secreta e tarefa de limpeza.

## Fronteira funcional

O Core fornece exclusivamente sessão/identidade, `ClientContext`, autorização e `context.resources`. O plugin revalida conta, serviço, estado, grant, alojamento, servidor e bases no Resource Registry antes de gerar e descarregar artefactos. Não importa SQL Manager, SFTP Manager ou Filer e não consulta as bases internas do Core.

O pacote inclui um executor HTTPS específico para alojamentos. O cliente assina pedidos HMAC com IDs opacos do Registry; o executor resolve-os numa configuração local root-owned, fixa o caminho relativo do site, schema e ficheiro de credenciais, rejeita replay, traversal, symlinks e ficheiros especiais, e chama apenas `/usr/bin/mariadb-dump` com `shell=False` e `--defaults-extra-file`. O cliente nunca envia comandos, caminhos, schema ou credenciais. O executor limita quantidade/tamanho de ficheiros e dump, concorrência e gera o ZIP num diretório privado. As credenciais locais devem ser contas técnicas MariaDB com privilégio apenas no schema autorizado; o software não consegue provar os grants MariaDB configurados pelo operador.

O transporte Core↔executor exige HTTPS com CA configurada, assinatura HMAC, nonce de utilização única e validade curta. O executor tem de escutar num IP privado fixo, com firewall restrita ao Core. Configuração do processo executor: JSON root-owned mode `0600`, com `hmac_key_hex`, `state_dir`, `sites_root`, `credentials_root`, `sites`, `listen_address`, `listen_port`, `tls_certificate` e `tls_key`. O formato de `sites` é `{resource_id: {path: "site-dir", databases: {resource_id: {name: "schema", credentials_file: "schema.cnf"}}}}`. Não incluir segredos na configuração de site nem no repositório. O entry point é `47flare-backup-executor --config /etc/47flare/backup-executor.json`.

O plugin mantém os ZIPs num diretório privado 0700, cada ficheiro 0600, metadados SQLite privados, escrita em chunks para disco, validação do ZIP, publicação atómica, quota por serviço/conta/global, máximo de artefactos, TTL, limpeza periódica, revogação administrativa, download autenticado com reautorização do site e auditoria. A configuração Core permite ajustar retenção, quotas e concorrência. ZIPs inteiros não são mantidos em memória.

## Associação de recursos

Resource Registry v1 resolve a cadeia `server → hosting → site → database` exclusivamente pelas relações `servers-manager.server.hosts_hosting`, `servers-manager.hosting.contains_site` e `servers-manager.site.uses_database`. O plugin valida conta, tipo, estado e acesso a cada recurso; não usa metadata para inferir associações. O catálogo host-owned aprova os tipos `server`, `hosting`, `site`, `database` e estas três relações. Os scopes de leitura pertencem ao `PluginDistributionSpec` aprovado pelo host, não ao manifesto do fornecedor: o manifesto `resource_registry` serve para declarar recursos e relações que o próprio plugin fornece.

O mapa local do executor deve ser provisionado pelo operador e corresponder aos IDs/associações do Registry; qualquer divergência é negada. Para uma primeira instalação, o host aprova a identidade, manifesto, capacidades e scopes no catálogo privado através do procedimento `PLUGIN_INSTALL_UNINSTALL_V1.md`; o Plugin Manager gere ativação e desativação. O helper MC-DEVOPS-01 continua reservado a atualizações de identidades previamente instaladas.

## Testes e estado da entrega

O harness de loader testa a distribuição no `create_core_app` real. Os testes do executor/store usam exclusivamente recursos temporários sintéticos, HTTPS local e um `dump_runner` de fixture. Isto valida o formato do ZIP e as fronteiras do plugin sem consultar filesystem/SQL de clientes. Não substitui a integração dos fornecedores de recursos, configuração real do executor em alojamentos, aprovação host-owned nem a prova de publicação.

## Backup completo multi-site (1.3.0)

O cliente pode pedir backup individual ou um único bundle de todos os sites distintos descobertos e autorizados na conta. Aliases/domínios não geram cópias quando apontam para o mesmo ID de site. Cada site é exportado pelo executor HTTPS/HMAC e os arquivos são combinados por streaming em disco temporário privado. O bundle coloca os ficheiros e os dumps SQL sob uma pasta de domínio saneada; com várias bases, cada dump usa um nome distinto. Se qualquer site falhar, o artefacto é descartado integralmente.

Os artefactos guardam o conjunto de sites, serviços, servidores e bases que os originaram. A listagem e o download voltam a validar todos os recursos, associação e permissão do utilizador. A página apresenta os artefactos ainda autorizados com tamanho, data, prazo e link autenticado; expirados e revogados deixam de poder ser descarregados. A geração é síncrona e a interface mostra o estado de preparação no formulário enquanto o pedido está em curso.

## Auditoria Core V1 (1.3.1)

Todas as emissões usam `context.services.audit.emit(event, fields)` com o envelope Core V1 (`category`, `result`, `severity`, `reason_code` opcional e `metadata`). Atribuição de ator, conta e correlação fica a cargo do Core. IDs de recursos usados para correlacionar operações são enviados apenas como `resource_hash`; paths, IDs brutos, credenciais, URLs de download e texto de exceções não são enviados.

São auditados pedidos/conclusões/falhas de backup individual e bundle, download, revogação, expiração agregada, recusas internas de identidade/permissão/recurso e tentativas de download indisponível. Artefactos ausentes, expirados, revogados e pertencentes a outra conta continuam a produzir a mesma resposta HTTP e reason-code genérico quando não há registo do artefacto associado à conta atual. Negativas feitas antes da execução da rota permanecem responsabilidade da autorização Core, evitando duplicação.

## Melhorias da experiência do cliente (1.3.2)

O histórico identifica backups individuais e completos, apresenta os sites incluídos, estado disponível, data, tamanho, número de bases e expiração. Links expirados respondem `410 Gone`; links de artefactos revogados, não autorizados ou ausentes mantêm `404` e uma mensagem comum para não revelar recursos de outras contas. Mensagens PT/EN explicam autorização, quota, limites e indisponibilidade, mantendo os códigos HTTP existentes nas restantes recusas.

## Medição de armazenamento (1.3.3)

O plugin declara o tipo canónico `backup_archive` no Resource Registry e mede o tamanho atual de cada ZIP protegido em bytes, sem atribuir quota de serviço. O ID do recurso é criado pelo `context.resources.register` na associação ativa `backup-manager.archives`; a referência externa é um hash do identificador do artefacto. A integração usa exclusivamente `context.services.plugin_ports["core.customer_storage"]`, quando o host a aprova. O Core mantém estas medições separadas e excluídas da quota contratada v1.

O histórico existente do cliente é medido na primeira listagem autorizada. Novos artefactos são medidos após criação; o worker tenta novamente medições que ficaram pendentes. Ficheiros ausentes são comunicados como `unavailable` com `usage_bytes=None`, nunca como zero. Expiração e revogação invalidam o recurso Registry antes da remoção do ZIP; a associação canónica e revisão ficam como referências no registo já existente dos artefactos, sem criar uma segunda tabela de inventário.

O catálogo host-owned tem de aprovar `core.customer_storage` em `port_keys` e a alteração do manifesto Resource Registry. Sem essa aprovação, o plugin não regista nem envia medições. `assigned_bytes` permanece nulo; não é inferida uma quota atribuída nem imposto qualquer limite de armazenamento global.

## Ações para assistentes (1.4.0)

O manifesto declara `sites.list` (sites elegíveis), `archives.list` (histórico/metadados) e `archives.create` (criação manual de backup individual). Não existe API de jobs assíncronos: a criação atual é síncrona e usa os limites de concorrência/quota do plugin. O Core candidato passa `principal`, `client`, `resource_id`, `idempotency_key` e `correlation_id`; o plugin compara o contexto recebido com a identidade/conta Core atual e volta a validar `backup:view`, associação do serviço, propriedade do site e grafo Registry.

No catálogo OAuth candidato, estas operações exigem `mcp:read`; a criação é `effect=write`, requer também `mcp:write` e confirmação Core explícita vinculada ao site/parâmetros. A capability funcional continua `backup:view`, usada também pela interface de criação. Nenhum scope OAuth de escrita está publicado no DEV. Cada action ID exige aprovação host-owned; a declaração do manifesto não concede acesso. O serviço elegível é `backup-manager.archives`.

| Action ID | Uso | Autorização e handler |
|---|---|---|
| `backup-manager.sites.list` | Inventário paginado de sites elegíveis | `backup:view`, conta ativa; `_eligible_sites` resolve alojamento, site, servidor e bases por Resource Registry. |
| `backup-manager.archives.list` | Histórico de artefactos da conta | `backup:view`, conta ativa; lista por `account_id`, volta a resolver cada artefacto contra Registry/estado/expiração e devolve apenas metadados. Não executa limpeza nem publica medições; isso é trabalho do worker/fluxo Dashboard. |
| `backup-manager.archives.create` | Execução manual de backup de um site | `backup:view`, scope Registry `site`; escrita medium, confirmação Core obrigatória, `mcp:write`; chama `_create_single_archive`, o mesmo método usado pela rota Web. |

O Core deve rejeitar catálogo/chamada se o plugin estiver inativo, se a conta não tiver grant/permissão efetivos ou se o serviço `backup-manager.archives` não estiver disponível. A ação não declara um campo `service` próprio: o host tem de ligar os IDs aprovados ao serviço no callback de disponibilidade/entitlement. O plugin, por sua vez, não lê tabelas Core: obtém identidade/conta pelos serviços Core e volta a resolver cada associação com `context.resources`. Na criação, valida novamente conta, site, servidor e conjunto de bases antes da publicação do ZIP e após um replay idempotente. Backups respeitam limites configurados de artefacto, conta, serviço, global e concorrência.

A criação encaminha para `_create_single_archive`, a mesma lógica da interface, e liga a chave idempotente do Core a um recibo no SQLite privado dos artefactos. O recibo é vinculado por hash a ator, conta, serviço, site e bases; o ZIP e o estado concluído são commitados no mesmo banco. Repetições com a mesma chave e vínculo reutilizam o arquivo pronto; vínculo diferente, operação pendente/falhada ou arquivo expirado/revogado falham fechadamente. A chave bruta não é persistida. O Core mantém também o seu ledger/confirmacão; os dois armazenamentos não formam uma transação distribuída.

As respostas contêm apenas estado e metadados mínimos, sem conteúdo ZIP/SQL, caminhos privados, credenciais ou URLs. O download continua no Dashboard autenticado. A criação de backup completo não é oferecida porque o contrato candidato não fixa, na confirmação, a lista exata de sites. Revogação é destrutiva e permanece exclusiva da operação Superadmin com `backup:manage`; restauro não está implementado. Não existe ação de download do arquivo no canal de assistente.

Compatibilidade verificada localmente contra o contrato candidato documentado em `feature/mission-control-mcp-operations` (`5df1821` nesta verificação), ainda não aprovado/publicado no DEV. O commit anterior do plugin não validava a nova assinatura nem tinha recibo de negócio. Os testes usam apenas contexto, executor, ficheiros ZIP e base sintéticos. Isto não ativa as ações no DEV nem prova integração com loader/runtime Core operacional.
