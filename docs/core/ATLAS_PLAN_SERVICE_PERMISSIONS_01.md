# ATLAS-PLAN-SERVICE-PERMISSIONS-01

## Contrato implementado

Os packages continuam a ser versões imutáveis do Core. A versão pode agora
declarar `service_catalog_ids` e `permission_defaults`:

- `service_catalog_ids` contém IDs existentes do catálogo Core. O formulário
  só apresenta serviços de catálogo ativos cujo plugin está ativo.
- `permission_defaults.manager` e `.member` contêm capacidades canónicas
  disponíveis no Core/plugin manager e incluídas no teto `capabilities` dessa
  versão.
- Versões antigas sem estes campos são lidas com listas vazias. Não recebem
  serviços nem grants retroativamente.

Os planos existentes **47Flare Managed — Plano A v2** e **47Flare Managed
Private — Plano C v2** não são recriados nem alterados por esta implementação.
Não houve alteração aos limites `service_limits`, quota contratada,
`monitoring_only` ou política de backups.

## Atribuição e serviços

`AdministrationStore.assign_package` valida o package, a conta e a última
versão, e é idempotente: repetir a atribuição da mesma combinação devolve a
atribuição existente sem criar novas associações ou eventos.

Cada serviço incluído é associado à conta através do catálogo oficial e da
tabela `core_account_services`, em estado `unprovisioned`: o serviço fica
disponível contratualmente no contexto da conta, sem afirmar que um recurso
físico foi provisionado. Bases de dados, caixas,
alojamentos, backups ou acessos SFTP continuam sujeitos aos fluxos dos plugins.
O binding `core_package_service_bindings` regista a proveniência das
associações criadas pelo package. Suspender/terminar uma atribuição ou remover
um serviço numa nova versão suspende apenas associações geridas por esse
binding; não apaga associação, recurso nem dados e não altera ligações manuais.

Ao criar uma conta com package, a operação transacional fixa a versão, associa
os serviços incluídos e regista a auditoria. O caminho existente de criação de
conta permanece idempotente pela chave de operação.

O esquema administrativo v10 inclui `core_package_service_bindings`. O arranque
reconhece v7, v8 e v9 e aplica a inicialização aditiva suportada sob o lock de
composição do Core. Em particular, v9 pode existir em instalações cuja migração
anterior não tenha criado esta tabela; o marcador passa para v10 apenas depois
da criação transacional. O arranque não altera diretamente a SQLite por fora do
store oficial nem cria associações de serviços físicas.

## Permissões e ajustes individuais

A capacidade do package define o teto. As predefinições são avaliadas com o
papel da membership ativa de cada utilizador e todas as packages ativas da
conta. O Core verifica sempre a autorização efetiva; para capacidades de
plugins também exige um serviço de catálogo ativo associado à conta, em estado
`active` ou `unprovisioned`. O segundo estado significa que o serviço está
contratado e autorizado, mas ainda não tem provisionamento confirmado. A simples
associação do serviço não concede permissões e a permissão não cria recursos.

Na ficha de permissões, o Superadmin pode manter a herança, negar uma
capacidade a um utilizador, ou permitir uma capacidade dentro do teto e com o
serviço ativo. Uma negação de conta continua a prevalecer. `inherit` remove o
ajuste individual e os grants individuais daquela capacidade, restaurando o
valor herdado. O `allow` individual é persistido mesmo quando coincide com o
valor herdado: se uma versão futura retirar a capacidade do teto, o ajuste
continua visível mas ineficaz; se uma versão futura voltar a incluí-la, a
decisão explícita volta a poder produzir efeito, sempre sujeita a serviço e
negações de conta. A operação é auditada e protegida por revisão concorrente
(`expected_revision`).

As atribuições podem mudar de package/versão pela ação HTML
`assignment_change` ou por `PATCH /api/v1/core/account-packages/<assignment_id>`
com `expected_version` e `package_id`/`package_version`. A alteração é
transacional, verifica a versão esperada e não remove recursos. Os grants
explícitos continuam guardados; deixam de ser efetivos quando a nova versão
retira a capacidade do teto.

## Compatibilidade e limites

Não foram alterados os contratos dos plugins, Plugin SDK, Resource Registry,
Service Entitlements ou autorização de recursos. A implementação usa o Core
API 1.1.0 e o catálogo de permissões declarado pelos plugins ativos. Não há
mudanças no SQL Manager, Maily, Stalwart ou MariaDB.

As quotas permanecem inalteradas e com a política existente. `monitoring_only`
é contabilização/monitorização; esta funcionalidade não afirma impor bloqueios
globais de armazenamento.

## Serviço contratado antes do provisionamento

O diagnóstico do SQL Manager revelou que o adaptador host-owned procurava a
associação de serviço através do resolver estrito de recursos provisionados.
Como uma atribuição de package cria a associação em estado `unprovisioned`, o
SQL Manager respondia que a conta não tinha serviço ativo antes de existir uma
base de dados. O Dashboard e os entitlements já tratavam esse estado como
disponível contratualmente.

O Core separa agora os dois usos: `available_service_id_for_key` e
`account_service_is_available` aceitam uma associação `active` ou
`unprovisioned`, desde que conta, catálogo, plugin e associação estejam ativos
e coerentes. Só estes resolvers são usados para Service Entitlements e para a
disponibilidade do SQL Manager. Os resolvers de recurso e provisionamento
continuam a exigir `active`; isto não cria recursos nem confirma provisionamento
físico. Remover/suspender a associação ou desativar conta/catálogo continua a
falhar fechadamente.

## Validação

Os testes locais usam contas, utilizadores, serviços e packages sintéticos.
Cobrem atribuição idempotente, associação sem duplicação, defaults manager/member,
isolamento A/B, deny/allow/inherit individuais, limite por versão, downgrade e
preservação de associações. A validação local não altera as atribuições dos
packages A v2/C v2 no DEV. A promoção DEV requer a branch reconciliada com a
release ativa e a execução do promotor oficial MC-DEVOPS-CORE-01.
