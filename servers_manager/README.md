# Servers Manager — plugin Atlas 1.5.3

Package independente para inventário administrativo de servidores, máquinas virtuais e containers. Compatibilidade: Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1 e contratos administrativos Atlas para diretório/contexto de contas e resolução de associações. A implementação acrescenta funcionalidades à S01 sem alterar os modelos ou os tipos de Registry existentes para servidores.

## Build e instalação

Na raiz deste checkout, com setuptools 84.2.1 e wheel 0.48.0 já disponíveis:

```powershell
$env:SOURCE_DATE_EPOCH='1704067200'
python -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir C:\artefactos\servers-manager .
```

A wheel fornece `servers_manager:create_plugin` no entry point `47flare.core.plugins`. O host aprova catálogo, hash, distribuição e ativação pelo fluxo normal. Instalar em ambiente isolado e correr `pip check` antes da instalação pelo host.

## Modelo de dados

A SQLite privada mantém as tabelas S01 e acrescenta `instances`, `instance_accounts`, `instance_registry_refs`, `instance_registry_relations` e `instance_registry_outbox` (schema 2). Uma instância tem UUID estável, tipo `virtual_machine` ou `container`, nome, identificador externo opcional, estado administrativo, ambiente, SO/tecnologia opcionais, descrição e timestamps. Cada instância tem um único host operacional direto.

VMs podem ter como host um servidor ou outra VM. Containers podem ter servidor, VM ou container. A validação percorre a cadeia completa e rejeita ciclos, tipos de host inválidos, hosts inativos e IDs próprios. Não existe limite artificial de profundidade. Cada associação a conta é explícita; as contas da instância têm de estar associadas ao host, mas não são herdadas. Alterar/arquivar hosts com descendentes ativos dependentes é recusado.

## Resource Registry

Os tipos v1 declarados são `server` (sem alteração ao schema S01), `virtual_machine` e `container`. São declaradas cinco relações: VM-host-servidor/VM; container-host-servidor/VM/container. Os recursos de instância publicam apenas nome, ambiente, estado, SO e tecnologia. Não são publicados identificador externo, descrição/notas, endereços, portas nem fingerprints.

O plugin resolve, por conta, o ID verdadeiro da associação `servers-manager.inventory`, publica o recurso e usa `context.resources.relate` para a relação ao host ativo da mesma conta. Guarda os IDs de recurso e relação por conta e usa outbox recuperável. Na revogação, remove primeiro a relação e depois invalida o recurso; o Registry v1 não propaga revogações automaticamente. Retentativas publicam hosts antes de filhos e revogam filhos antes de hosts. O Registry e a SQLite do plugin não partilham transação distribuída.

O seletor de contas usa `core.account_directory.list_active()` e cada alteração valida IDs com `core.account_context.resolve(account_id)`. Não há cópia local de contas nem leitura da SQLite/Core. Uma relação nunca concede acesso transversal a contas.

## Interface e autorização

As páginas de instâncias fazem parte do mesmo plugin, com PT/EN, layout responsivo, listagem/hierarquia, registo, edição e detalhe. Todas as rotas estão protegidas pelo Core e os handlers confirmam Superadmin; operações POST dependem do CSRF do Core. A navegação declarativa usa `roles: ["superadmin"]`.

Não há ligação a Proxmox, VMware, Hyper-V, KVM, LXC, Docker ou Podman; o campo tecnologia é livre. Não há SSH, API de containers, migração, clusters, HA, descoberta ou monitorização.

## S04A — Diretórios e raízes documentais

O schema 4 acrescenta diretórios com UUID próprio, caminho absoluto declarativo POSIX ou Windows, tipo extensível, estado, ambiente, anfitrião direto (servidor/VM/container), alojamento opcional e relação muitos-para-muitos com sites. Um site pode designar no máximo um dos diretórios associados como raiz documental. Alterar o caminho preserva o UUID. A validação é lexical; o plugin não consulta nem resolve o filesystem.

O acesso administrativo mantém-se Superadmin no backend e usa CSRF do Core. As contas são selecionadas por `core.account_directory` e validadas por `core.account_context`; associação de diretório é explícita e tem de estar autorizada no anfitrião/alojamento. O Registry v1 publica `directory` e relações `has_directory`, `uses_directory` e `document_root`. O caminho, notas e outros dados privados ficam fora do Registry. Revogações removem relações antes de invalidar recursos. Reassociações de sites/hosts são bloqueadas enquanto diretórios dependentes as tornarem incoerentes.

Não existe no SDK/Registry consultado um contrato de leitura partilhada e autorizada do caminho privado do plugin por Filer/SFTP. A S04A não passa caminhos para esses plugins nem executa operações de ficheiros; essa integração requer contrato próprio e autorização explícita no Atlas.

## Testes

## S04B — Serviços e bases de dados (inventário declarativo)

O schema 5 acrescenta serviços de bases de dados e bases lógicas registadas, com IDs estáveis, timestamps, ambiente, estado administrativo e relações explícitas. Um serviço pode ser externo ou estar alojado num servidor, VM ou container; uma base pertence a um serviço e pode associar-se a vários sites. A hierarquia operacional existente continua a determinar apenas o anfitrião direto. As contas da base têm de pertencer ao serviço, e os sites associados têm de partilhar pelo menos uma conta com a base. Não há herança implícita de acesso.

O Registry v1 declara `database_service` e `database`, mais relações server/VM/container→serviço, serviço→base e site→base. A publicação é por associação real de serviço à conta e usa outbox/checkpoints recuperáveis. A allowlist publica apenas nome administrativo, ambiente, estado administrativo e motor do serviço. Endpoint, porta, protocolo, versão de motor, nome real da base e descrição ficam privados. O plugin não liga ao servidor de bases nem executa SQL.

A interface administrativa PT/EN permite listar, registar, editar, associar a host, contas e sites, consultar detalhe e arquivar serviços/bases. Rotas exigem Superadmin no backend e POST usa CSRF do Core. Serviços com bases ativas ou ainda publicadas não podem ser arquivados nem perder associações necessárias; não há cascata de eliminação.

Interoperabilidade futura com SQL Manager continua sem contrato de provider/importação aprovado: requer ingestão autorizada e idempotente, mapeamento de IDs, origem, confirmação de operações/tombstones e reconciliação de renomeações/migrações. Esta versão não depende do SQL Manager nem altera o seu plugin.

`tests/test_servers_manager.py`: 40 testes passam contra os contratos Atlas e o `SQLiteResourceRegistry` real. Incluem migração schema 4→5, isolamento e associação explícita, metadados allowlisted, publicação/update/revogação das relações, integração HTTP Superadmin com CSRF e bloqueio de utilizadores sem privilégios. A instalação DEV não faz parte da S04B.

## S05 — Consolidação e interoperabilidade

A versão 1.5.0 mantém schema 5 e os tipos/relações Registry existentes. O resumo administrativo apresenta totais por categoria, estados e outboxes pendentes; as listagens permitem pesquisa e filtros locais por estado, ambiente, conta e anfitrião quando aplicável. Os detalhes ligam recursos relacionados, erros 400/404 têm mensagens PT/EN sem traceback, e a seleção de contas usa `core.account_directory`. Superadmin, autorização backend, CSRF, outboxes e auditoria existentes são preservados.

Os contratos e lacunas de descoberta/integração para SQL Manager, Filer, SFTP Manager e Domainer estão documentados em [`docs/servers-manager-interoperability-s05.md`](../docs/servers-manager-interoperability-s05.md). O plano e os limites de validação estão em [`docs/servers-manager-s05-plan.md`](../docs/servers-manager-s05-plan.md). Não existem operações operacionais nos plugins especialistas nem migrações S05.

A suite da S05.1 contém 44 testes, incluindo descoberta através do Registry real do Core com isolamento entre duas contas, filtros por tipo e filtros combinados, mensagens de erro PT/EN, CSRF, persistência e publicação/revogação. A integração visual usa o template partilhado `client_base.html` do Mission Control; o shell fornece o CSS base, tema, dock, menu e pesquisa, sem uma navegação global duplicada pelo plugin.

O filtro `type` usa os valores efetivos das entidades em cada listagem (servidores, VMs/containers, alojamentos, aplicações, diretórios, motores SQL e motores das bases associadas). Valores não presentes nessa listagem são rejeitados com HTTP 400; pesquisa, estado, ambiente, conta e anfitrião mantêm-se independentes.

## MC-SERVERS-UX-01 — shell Mission Control

Todas as páginas administrativas e erros esperados herdam o template partilhado `client_base.html`. O catálogo `dashboard_shell_tools` e o menu registado pelo plugin são fornecidos/autorizados pelo Core; o plugin não cria dock, pesquisa nem navegação global próprios. Os estilos locais ficam limitados aos componentes de inventário e herdam cores, tema, largura e responsividade do Mission Control.

## MC-SERVERS-OPERATIONS-01 — associações administrativas

Na versão 1.5.3, os formulários de alojamentos, sites, serviços e bases explicam o âmbito de conta exigido pelo anfitrião/recurso pai. As listagens e os detalhes apresentam a etiqueta atual `nome (id)` do `core.account_directory`; não há cópia persistente de contas. A validação backend existente continua a confirmar contexto e associação explícita antes de qualquer escrita/publicação. Não há alterações ao schema 5, permissões, tipos/relações Registry ou operações SFTP. Ver [relatório de validação](../docs/mc-servers-operations-01.md).

## SERVERS-MANAGER-UX-02 — formulário e conectividade

A versão 1.5.15 sincroniza a língua renderizada pelo servidor com a preferência `47flare_lang` do Dashboard Shell. Um asset JavaScript servido pelo plugin lê a preferência existente e reage às escolhas PT/EN do menu, pedindo novamente a mesma página quando necessário; o backend valida estritamente `pt`/`en` e usa a preferência do browser apenas como fallback. Não cria uma preferência independente nem altera o Core.

A versão 1.5.13 organiza o registo em Identificação, Conectividade, Autenticação, Sistema e Contas. Nome, domínio/hostname, IPv4/IPv6, ambiente, estado e descrição mantêm-se no modelo. A classificação física/virtual deixou a listagem principal e passou a opcional; novos registos usam `unclassified`. A propriedade deixou o formulário; novos registos usam `unspecified`, e edições sem estes campos preservam os valores legados. O fingerprint antigo continua visível como legado e nunca é tratado como uma host key verificada.

O perfil de inventário oferece SSH e porta 22 por omissão, portas personalizadas e um catálogo nomeado restrito ao Superadmin, guardado numa tabela auxiliar aditiva. O schema principal continua em 5: a versão anterior ignora a tabela nova e continua compatível com rollback. Guardar um servidor não abre ligações de rede. O catálogo e a página mantêm CSRF e autorização Core. Nenhuma chave privada ou passphrase é recolhida.

O Core/SDK disponível não oferece executor SSH, perfil de host-key pinning, resolução A/AAAA, catálogo de túneis WireGuard ou Secret Store por servidor. O `core.dns_resolver` documentado noutra branch só aceita MX/TXT/CNAME e não pode satisfazer consultas A/AAAA. Portanto, deteção DNS, teste SSH, deteção do sistema operativo, upload/cola de chave, passphrase e seleção WireGuard ficam indisponíveis, com explicação na interface. Ver [limites e contratos de conectividade](../docs/servers-manager-ux-02.md).
