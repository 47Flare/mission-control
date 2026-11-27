# MC-BACKUP-03 — compatibilidade e limites

## Código-base

Branch de trabalho `feature/mc-backup-03`, atualmente baseada na HEAD `bf738f6505447f5031b1bc661d9a7eee3234282d` de `feature/mc-admin-simple-01`. A verificação oficial `plugin-dev.ps1 status` identificou a instalação ativa `atlas-mc-admin-simple-01-bf738f6`, composição `2b85c2eae424`, Core/worker ativos e health HTTPS 200. A base inicial `f4c4fc74ab78eedc08fccab8c7dbb5c15508cef4` era ancestral direta; a branch foi avançada seis commits sem conflitos, preservando todos os ficheiros do Backup Manager. A referência antiga `feature/mc-core-baseline-01` / HEAD `157bafc1b2aca22050ba12ab6b8b32db1697e901` não foi usada como base. Código Backup Manager 1.0.0/1.1.0 preservado como origem do plugin.

## Contratos oficiais usados

- Plugin Contract v1.0 / Core API 1.1.0: manifesto, entry point verificado, configuração, políticas por rota, navegação, CSRF do host e lifecycle.
- Resource Registry v1: `context.resources.discover/get/related`; leituras scoped à conta da sessão e autorizadas pelo Core por recurso.
- Core identity, `ClientContext`, AuthorizationService e AuditService.
- Não há dependência de SQL Manager, SFTP Manager ou Filer para obter conteúdo. O executor remoto está incluído no Backup Manager e fala apenas um protocolo HMAC/HTTPS fechado.

## Capacidades disponíveis e em falta

O Registry v1 permite aos fornecedores declarar recursos/relações e ao host aprovar `resource_read_types` / `resource_read_relations`. Os manifestos atuais de Filer, Hosting e SQL-Eler não declaram `resource_registry`; a forma `filer.hosting.runs_on` está nos documentos de arquitetura, mas não é publicada por esses pacotes. Não existe atualmente relação consumível alojamento→servidor nem alojamento→base de dados. Os fixtures E2E declaram essas relações/metadados sintéticos, mas não provam adoção pelos fornecedores ativos. Para integração, os fornecedores têm de passar a registar os recursos e ambas as relações através do contrato Registry existente, e o catálogo host-owned tem de aprovar scopes de leitura. Isto não exige contrato novo no Core e não autoriza acesso direto aos dados dos fornecedores.

O Core não fornece execução remota de backup nem armazenamento de objetos temporários. O primeiro foi implementado no plugin. O segundo é um store privado e disk-backed incluído no plugin e sob o seu lifecycle. Nenhuma fonte de dados real ou segredo SQL é lido nos testes.

## Limites de publicação

A composição DEV ativa não contém `backup-manager`. O instalador oficial é update-only e compara com a identidade predecessor aprovada e instalada; não cria identidade/catálogo/entitlement para um plugin novo. O catálogo não aprova `backup-manager`, os scopes Resource Registry nem a configuração de executor. Não se altera o Core para contornar esse bloqueio. Logo, esta entrega pode ser preparada e testada localmente, mas não pode ser instalada de forma oficial enquanto o host-owned catalog/provider data não forem aprovados.

## Validação realizada

O fluxo sintético cliente→Dashboard→Resource Registry v1→executor local HTTPS→ZIP em disco→download foi exercitado com um cliente, alojamento, servidor e base sintéticos. O dump SQL é produzido por um `dump_runner` de fixture; não se liga a MariaDB real. O wheel 1.2.0 foi instalado num venv isolado e carregado pelo loader verificado de `create_core_app`.

Passaram 7 testes autónomos, 7 testes de regressão 1.0.0, 5 testes de loader/distribuição e 22 testes oficiais do Resource Registry. Cobrem autenticação/política Core, isolamento entre contas, HMAC, replay, TLS, associações pelo Registry, ZIP e caminhos, quotas por serviço/conta/global, concorrência, expiração, revogação e ciclo de ativação/desativação. `compileall` passou. A validação real de `mariadb-dump`, grants SQL limitados e executor provisionado num alojamento não foi feita.

O percurso sintético está validado, mas o critério de cliente na instalação principal ainda não está satisfeito: falta a associação base→alojamento no fornecedor SQL, aprovação host-owned da identidade/scopes do plugin e instalação oficial. A administração atual expõe revogação e eventos de auditoria; a listagem/histórico e alteração de elegibilidade por Superadmin não fazem parte desta versão. O executor só deve ser provisionado em alojamento depois da aprovação correspondente, com credenciais MariaDB por schema e firewall limitada ao Core.
