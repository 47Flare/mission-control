# Auditoria de administração Core 2.0

Data: 2026-11-13. Âmbito: Core standalone DEV, CT 47000. Esta auditoria preserva a Fase B e o SDK v1; não integra a branch de consolidação.

## Verificação do Dashboard

Sessão Superadmin já aberta no Chrome em `https://core.47flare.com`.

| Área | Observação | Resultado |
|---|---|---|
| Clientes | Criados no Dashboard um cliente sintético pendente, associação `manager`, pacote existente e serviço Core. Convite ficou desmarcado. | Registo e associações foram persistidos; o trilho de auditoria mostrou `user.created`, `account.created`, `membership.created`, `package.assigned` e `service.associated`. Não foi enviado email. |
| Contas e associações | A lista mostrou a conta sintética e a associação. A associação da Patrícia a Valentim e Filhos manteve-se `member`; não foi alterada. | Confirmado no navegador. |
| Pacotes | Criado pacote sintético com `core.client_services` e teto contratado `servers:view`. | Catálogo mostrou versão ativa; não concede grant individual por si. |
| Serviços | Criado serviço sintético Core (`other`) e associado através do formulário de cliente. | Associação auditada; sem provisionamento remoto. |
| Permissões | Formulário apresenta utilizador, conta, capacidade, grant, override `deny/allow` e trilho auditado. | Grant de teste não submetido: a política de confirmação de ações no navegador exige confirmação imediata antes de ampliar acessos. Nenhuma permissão foi concedida. |
| Plugin Manager | `core2-reference` está instalado, mas desativado; nenhum plugin de negócio está ativo. | Configuração declarativa dinâmica de plugin não pôde ser validada operacionalmente nesta composição. |
| Recursos | O Resource Registry está instalado e disponível no contrato, mas o catálogo operacional não contém recursos de plugins. | Associação e autorização de recursos de plugin não puderam ser comprovadas com plugin de negócio ativo. |

Os registos criados para esta verificação usam dados sintéticos `example.test` e identificadores `Atlas Admin Audit … 20261113`. Permanecem no DEV como registos de QA pendentes, sem grant e sem convite; não são dados de cliente.

## Falha concreta corrigida

Em `/dashboard/admin/core/customers`, escolher um pacote existente e submeter com o campo de pacote personalizado vazio falhava na validação nativa do browser. A causa era a leitura de `localStorage` de idioma antes de inicializar o seletor `choice`: com idioma guardado, a função de atualização acedia à variável `const` ainda na zona temporal morta, interrompia o script e deixava o campo personalizado `required`.

A inicialização foi reordenada: os controlos e listeners existem antes de aplicar o idioma guardado, e a alternância do pacote continua a desligar/desobrigar os campos personalizados quando é escolhido pacote existente. Foi acrescentado teste de regressão. A release publicada ainda serve o código anterior até uma nova publicação.

## Comparação com a consolidação de 46 commits

- A branch `feature/atlas-core2-consolidation` está em `f81eeab7d2ed294f0a4efaceb19df5218e11eccb`; contém 46 commits após a base `2bd81f6`.
- A Fase B (`feature/atlas-core2-phase-b`, `ac2d939`) é ancestral da base atual `feature/atlas-resource-registry` (`b4f8953`), mas não da branch de consolidação.
- A consolidação reutiliza o número de schema v6 para grants com `resource_type`; a Fase B usa v6 para catálogo de serviços e idempotência de clientes. É uma colisão de migration.
- A branch de consolidação altera APIs do `AdministrationStore` e remove/reestrutura rotas/template da Fase B quando comparada por árvore. Um merge direto pode remover a criação integrada de cliente e não é seguro.
- Nenhum commit daquela branch foi integrado ou publicado nesta auditoria. Só deve ser considerado um port seletivo após contrato de migração versionado e testes de paridade com Fase B/SDK v1.

## Validação local

Comando: `python -m unittest tests.test_core2_phase_b tests.test_core_resource_registry tests.test_plugin_configuration tests.test_core_plugin_registry_contract tests.test_standalone_composition`.

Resultado focado: **33 testes aprovados**. A suite completa foi executada com `FLAREBO_LAB=1`: **1100 aprovados, 17 ignorados, zero falhas**. Sem o marcador de laboratório, os testes que dependem de `test_panel.py` recusam intencionalmente a importação.

## Estado e pendências

- Código de referência antes desta alteração: `atlas-resource-registry-798cde5` (`798cde5ac570fa18068ac8e3c062d76d79a4c7ad`).
- Código publicado após correção: `atlas-core2-admin-bbd3618`, commit `bbd3618283af87300d8cecf03869d08533eb7ab1`; artefacto SHA-256 `e2987b34c55ce85433c960126502621036bf611dba07db44054e86f58baeddab`.
- Serviço verificado no CT: `47flare-core-standalone.service`, utilizador `flarecore`, `WorkingDirectory` na release `atlas-core2-admin-bbd3618`; reinício com `ExecMainStatus=0`, `active/running`, listener Gunicorn em `192.168.1.100:18770`.
- Antes do restart foi criado backup privado `/opt/47flare-core-standalone/private-backups/20261113T175435Z-atlas-core2-admin-bbd3618/`. As quatro cópias SQLite passaram `integrity_check=ok`; SHA-256 dos dados e cópias de configuração ficam apenas em `backup-manifest.private.json`, fora do Git.
- HTTPS pós-restart: `/dashboard/login` 200, `/core/health` 200 e página administrativa sem sessão 401. Nenhuma migration ou alteração de dados foi executada pela release.
- O acesso por `ssh root@192.168.1.1` foi recusado por chave; o helper `node1.ps1` com a chave de host/identidade provisionada permitiu consultar o estado do serviço. A tentativa de `git ls-remote` ainda falhou no helper Git Credential Manager/`gh auth git-credential`; não fazer force-push nem alterar credenciais.
- A permissão por utilizador, a gestão de configuração dinâmica do plugin e recursos de negócio ficam por validar no Dashboard: o primeiro depende de confirmação explícita no momento do grant; os outros não têm plugin ativo/recursos operacionais nesta composição.
- A release está publicada; a correção específica do formulário necessita da confirmação final em sessão Superadmin real pós-release. A sessão real usada antes do restart comprovou a jornada de criação e associações, mas a navegação autenticada não foi repetida após o restart.
# Fecho da validação final — 2026-11-13

O relatório final desta auditoria está em [`releases/atlas-core2-admin-final-7fba531.md`](releases/atlas-core2-admin-final-7fba531.md). A release atualmente ativa é `atlas-core2-admin-csp-7fba531` (commit `7fba531eab8f665e6f2edbcc170c3be71793543c`); substitui os estados intermédios descritos abaixo.

Confirmações finais: suite completa 1101 aprovados/17 ignorados; HTTPS `/dashboard/login` e `/core/health` 200; administração consultada em Chrome autenticado; cópia privada consistente anterior à publicação. O utilizador de QA continua pendente, pelo que o Core recusou disponibilizar-lhe o grant live. Não foi criado grant nem override residual. A cobertura sintética HTTP comprova grant, listagem autorizada, isolamento de outra conta e bloqueio imediato após revogação.

