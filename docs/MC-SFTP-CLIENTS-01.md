# MC-SFTP-CLIENTS-01 — gestão SFTP por conta e alojamento

## Implementação

O plugin passa a `0.3.0`. A descoberta do inventário usa exclusivamente `context.resources`: `discover("hosting")`, descoberta de `server`/`virtual_machine`/`container` e relações `servers-manager.*.hosts_hosting`. A lista é derivada do `ClientContext` selecionado no Core. Cada alojamento é novamente obtido por `get()` e autorizado antes da apresentação ou de um efeito remoto. IDs enviados pelo browser nunca escolhem a conta.

Os dados operacionais que o Resource Registry não publica (ID de servidor do agente, endpoint, porta, fingerprint da host key, capacidades e referência administrativa opaca) vêm de um `hosting_target_resolver` fornecido pelo host. O adapter deve confirmar que a referência do servidor coincide com a relação do Registry. Sem esse adapter, o alojamento pode ser descoberto, mas fica sem gestão SFTP. O plugin não deriva caminhos, endpoints nem IDs de alojamento a partir de texto do utilizador.

Cada acesso guarda a conta, o alojamento e o `principal_id` que o criou. Utilizadores veem e gerem os próprios acessos; um utilizador com `sftp-manager:admin` pode gerir os acessos da conta. O recurso `sftp_access` é publicado na associação ativa do serviço `sftp-manager.access`, com metadados não secretos, e ligado ao recurso de alojamento pela relação declarada `sftp-manager.access.on_hosting`. A revogação persiste o resultado remoto antes da limpeza do Registry; uma repetição tenta concluir a limpeza idempotente.

O limite quantitativo `max_accesses` é lido pela porta `core.service_entitlements` para `sftp-manager.access` e `sftp-manager:create`; a reserva é contada por conta numa transação SQLite `BEGIN IMMEDIATE`, incluindo operações pendentes, antes de chamar o agente. Um limite ausente significa que o pacote não declara esse limite. Uma porta ausente ou inválida bloqueia a criação. As capacidades `core.service_entitlements`, `core.account_context` e `core.account_directory` têm de ser aprovadas pelo catálogo/Plugin Manager host-owned. Para Superadmin, a porta `core.account_directory.list_active()` fornece as opções de conta; cada ID é validado pela porta Core `core.account_context` em cada pedido. O parâmetro `account_id` só seleciona um contexto Core validado, nunca autoriza por si só a conta. Leituras Registry, autorização e entitlements recebem esse contexto explícito. A revogação usa a conta persistida no registo do acesso e volta a validá-la com `core.account_context`.

O menu do Dashboard é registado pela navegação declarada no manifesto e por `context.add_menu_item`, com a permissão `sftp-manager:view`, para integração com o Shell, Dock e pesquisa. A UI conserva PT/EN e transforma falhas em mensagens localizadas; os detalhes internos de exceções não são devolvidos ao browser.

## Dependências do host e Servers Manager

Contratos consultados: Plugin Contract v1 / Core API 1.1.0; Resource Registry v1, referência `feature/atlas-resource-registry` em `b4f8953`; Service Entitlements e `core.account_context`, referência `feature/atlas-service-entitlements` em `eb3945e`, release DEV documentada como `atlas-service-entitlements-7eda848`.

O manifesto declara `sftp-manager.access` como serviço próprio. A conta precisa de uma associação ativa desse serviço, e a composição do host tem de permitir a chave de serviço e os scopes de leitura de `hosting`, `server`, `virtual_machine`, `container` e as relações de alojamento. O Plugin Manager deve permitir as portas Core usadas. O plugin não cria associações nem ativa serviços.

O manifesto do Servers Manager publica inventário e relações de alojamento, mas não publica endpoint SFTP, pin de host key, referência administrativa para o agente ou resolução operacional para o agente. Essa associação ainda requer o adapter host-owned descrito acima, além de um agente compatível já provisionado. Não se consulta SQLite ou qualquer base privada do Servers Manager, e não se altera esse plugin nem o Core nesta missão.

Os registos de acesso anteriores à versão 0.3.0 migram `principal_id` vazio. Permanecem acessíveis a quem tem `sftp-manager:admin`; não são atribuídos automaticamente a utilizadores, porque não há prova contratual de quem os criou.

## Validação e publicação

Os testes usam dois utilizadores, duas contas e dois alojamentos sintéticos. Verificam descoberta limitada ao contexto, associação ao alojamento, tentativas de acesso cruzado, permissão de administração, quota de conta sob concorrência, publicação e relação no Registry, revogação com recuperação de falha, auditoria sem material de chave, autorização Core, CSRF, mensagens HTML/PT e integração de navegação. Nesta alteração foram executados 45 testes do SFTP Manager; 13 testes do agente (1 ignorado por depender de Linux real) e 2 testes do Dashboard Shell pertencem à validação anterior do artefacto 0.3.0 e não foram repetidos nesta alteração.

Wheel de referência original 0.3.0: `47flare_sftp_manager-0.3.0-py3-none-any.whl`, SHA-256 `948ca8e8a48820debceb37afbdcdad9264a365ddf67bde1a243b753fc1512253`.

## Resultado MC-SFTP-INTEGRATION-01 — estado naquela revisão

Foi acrescentada uma vista de seleção de conta exclusiva para Superadmin. A lista provém de `core.account_directory.list_active()`; leituras do Registry, verificação da permissão, quota e mutações usam o contexto emitido por `core.account_context`. O fluxo comum de cliente continua preso ao `ClientContext` e não aceita selecionar outra conta. Os formulários e redirects preservam a seleção para que detalhe, administração e agente continuem sob a mesma conta validada.

Na revisão MC-SFTP-INTEGRATION-01, o binding de destino continuava deliberadamente fail-closed. O contrato publicado pelo Servers Manager fornecia recursos `hosting` e relações `hosts_hosting`, mas ainda não a associação operacional SFTP. Os campos genéricos de gestão SSH do servidor nunca foram usados como substituto. **Estado superado pela configuração host-owned do segundo perfil**: consultar `MC-SFTP-ENTITLEMENTS-04.md`.

No snapshot inicial desta candidata, o host ainda tinha de aprovar as portas, scopes Registry, relações e serviços indicados acima. **Esse estado é histórico e foi supersedido**: ver `MC-SFTP-ENTITLEMENTS-04.md` para o estado DEV verificado em 2026-11-28. Em particular, `port_keys` são autorização host-owned e não um campo de manifesto; a composição DEV atual já concede `core.service_entitlements` ao SFTP Manager.

Naquela revisão permanecia necessária uma capacidade host-owned de binding. A configuração em DEV já disponibiliza ao SFTP Manager a associação sintética A autorizada, endpoint e estado; a operação de criação continua bloqueada pelo pacote/entitlement da conta A descrito em `MC-SFTP-ENTITLEMENTS-04.md`.

Validação daquela revisão: `python -m unittest discover -s tests -p test_sftp_manager.py -q` com o Python da `.venv-sftp-build` e dependências de `devdata/testdeps`: 45 aprovados. Também passaram `test_sftp_linux_agent.py` (13, 1 ignorado por requerer Linux real), `test_dashboard_shell_optional_plugin.py` (2) e `test_plugin_distributions.py` (21). Foi construída a wheel daquela revisão e o comando oficial `plugin-dev.ps1 verify` confirmou o hash `7613cec9daae96f9ffa88c36d330e1d70f76d5662ea4884baa37cc04df3cba42`; a wheel contém o novo template de seleção de conta. O estado atual do DEV, a composição instalada e o bloqueio de entitlement da conta A estão registados em `MC-SFTP-ENTITLEMENTS-04.md`.
