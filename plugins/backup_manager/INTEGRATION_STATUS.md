# MC-BACKUP-05 — integração com o Registry publicado

## Versões e contratos

- Backup Manager: 1.2.1 (correção de integração da 1.2.0; sem reescrita).
- Plugin Contract v1.0 / Core API 1.1.0.
- Resource Registry v1 publicado no Core DEV.
- Fornecedor proprietário dos recursos: Servers Manager 1.5.4.

## Resolução e autorização

O fluxo cliente parte de `context.resources` e percorre somente relações aprovadas pelo host: `server → hosting` (`servers-manager.server.hosts_hosting`), `hosting → site` (`servers-manager.hosting.contains_site`) e `site → database` (`servers-manager.site.uses_database`). Os IDs são os IDs opacos devolvidos pelo Registry. Cada descoberta/relação é scoped à conta ativa e autorização Core; antes de pedir execução, antes de publicar o artefacto e antes do download, o plugin volta a fazer `get`/`related` dos recursos envolvidos e compara conta, tipos, estados, serviço, servidor e conjunto de bases. Metadata não é usada para inferir associações nem elegibilidade.

Scopes mínimos para a aprovação host-owned: tipos `server`, `hosting`, `site`, `database`; as três relações acima. O contrato atual não declara scopes consumidores no manifesto: o parser de manifesto só permite `resource_registry` para declarar tipos/relações que o próprio fornecedor cria, e a documentação SDK reserva `resource_read_types` / `resource_read_relations` à política host-owned `PluginDistributionSpec`. Não foi criada extensão Core nem campo de manifesto não suportado.

## Execução e armazenamento

O executor HTTPS/HMAC próprio do Backup Manager permanece o único executor. Recebe apenas IDs Registry e resolve-os em mapa local root-owned de sites e bases; o caminho e o nome SQL não são aceites do cliente. Rejeita traversal/symlinks e executa apenas `mariadb-dump` com credenciais técnicas específicas da base. ZIPs são produzidos por streaming e armazenados no store privado do plugin com quotas, expiração, revogação e autorização renovada no download.

## Estado de publicação

A versão 1.2.0 não foi instalada porque usava relações inexistentes no contrato publicado. A 1.2.1 passa os testes locais contra a implementação SQLite do Registry e o loader atual do Core. No DEV foram criados, pelas páginas administrativas oficiais do Servers Manager, uma conta marcada sintética, servidor, alojamento, site, serviço MariaDB declarativo e base sintética; o Registry apresenta as relações do servidor ao alojamento, alojamento ao site e site à base. Nenhuma relação foi inferida de metadata.

O host tem `/usr/bin/mariadb-dump`, mas o serviço MariaDB está inativo e o servidor `mariadbd`/inicializador não está instalado no CT 47000. Por isso a prova de dump real não está disponível neste ambiente; não foi consultada a base de dados partilhada dos clientes, nem instalada uma MariaDB no Core. O percurso local usa o executor HTTPS/HMAC e um dump SQL fixture sintético, explicitamente marcado como tal.

A instalação inicial no host pode usar o procedimento oficial `PLUGIN_INSTALL_UNINSTALL_V1.md`: aprovação host-owned no `plugins.json` privado, wheel instalada offline e estado inicial desativado, seguido de ativação pelo Plugin Manager. A aprovação e instalação em DEV, a configuração privada de um executor sintético, a concessão mínima de permissão ao cliente e o teste visual de download continuam pendentes. A criação dos recursos de laboratório alterou apenas o inventário sintético da conta `Backup Manager E2E 20261127`; não alterou recursos comerciais.

Validação local: 15 testes do Backup Manager (autónomo e regressão) e 6 testes do loader SDK/Core, executados contra o checkout Core `feature/mc-sftp-host-02` (`5f9b9bfc03b4cc846ed9605aad0df3915d331bc1`), que corresponde à release DEV ativa, passaram. A suíte inclui o parser standalone de `plugins.json`, os scopes mínimos, o loader da wheel, o estado desativado e a negação Core. O harness de regressão foi corrigido para restaurar `core.contracts` após importar o plugin legado, evitando contaminar os testes do Registry real.

## MC-STORAGE-PROVIDERS-01 — alteração preparada em 1.3.3

A versão 1.3.3 declara o tipo Resource Registry canónico `backup_archive`, mede os bytes atuais do ZIP através do port `core.customer_storage`, representa ficheiro em falta como desconhecido e revoga o recurso ao expirar/remover o ZIP. Os backups ficam separados da quota contratada pelo contrato Core v1; nenhuma quota global é imposta. A integração não cria uma nova tabela.

A autorização host-owned ainda não existe na instalação DEV: o catálogo ativo de `backup-manager` tem `port_keys: []`. O preflight MC-DEVOPS-01 também recusa a alteração de `resource_registry` como `wheel_contract_change_requires_host_approval`. É necessária aprovação Atlas/host do tipo `backup_archive` no manifesto e da chave `core.customer_storage` na entrada host-owned. A chave não é declarada no manifesto nem concedida pelo plugin. Sem aprovação, não se pode instalar nem provar escrita no ledger ou visualização no Core. Até lá, o plugin ignora a medição indisponível sem reportar zero.
