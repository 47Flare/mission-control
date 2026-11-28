# MC-REGISTRY-RECOVERY-02 — Servers Manager

## Contratos

- Plugin Contract v1.0 / Core API 1.1.0.
- Resource Registry v1.
- Extensão **Administrative State Inspection v1**, conforme `docs/core/PLUGIN_RESOURCE_ADMIN_STATUS_V1.md`, no Core DEV `atlas-mc-registry-state-01c-abc1789`.
- Plugin Audit and Technical Events v1.0 (MC-LOGS-02), através de `context.services.audit`.

## Diagnóstico

Os detalhes administrativos de servidor, VM, container, alojamento, site, diretório, serviço de bases de dados e base individual consultam `context.resources.inspect_status` para cada ID Registry local conhecido e conta explicitamente associada. Cada chamada usa `core.account_context` para essa conta; a extensão Core volta a validar identidade Superadmin, autorização `admin:accounts:view`, provider e tipo. `None` é apresentado de forma indistinguível para recurso inexistente, conta/provider alheio ou scope recusado. As mensagens de motivo são traduzidas PT/EN e incluem o código estável, estado persistido e épocas disponíveis.

A consulta é read-only e o Core gera `resource.admin_status_inspected`. O painel mantém separado esse estado efetivo da outbox local do plugin. Não lê IDs fornecidos pelo browser como autoridade, persistência do Core ou SQLite do Registry.

## Recuperação suportada

O contrato de inspeção não reativa referências. O mecanismo oficial disponível é o registo normal do provider através de `context.resources.register` e das operações normais de relação. A implementação do Registry pesquisa a identidade na época atual e gera uma referência nova quando a anterior pertence a uma época antiga. A outbox do Servers Manager permite reprocessar um único servidor ou alojamento por conta, sem `reconcile_all` global.

O formulário de reconciliação só aparece quando o motivo é `provider_epoch_mismatch`, o inventário está `active` em ambiente `development` e o nome contém a marca explícita `synthetic` ou `test`. O backend repete todas essas verificações, confirma a associação local à conta selecionada, verifica novamente o estado no Registry, exige POST com CSRF Core e Superadmin, cria uma única tarefa por conta e chama o sync normal. Para alojamento, o host é revalidado apenas na conta selecionada antes de a relação ser novamente publicada. A operação termina como concluída apenas se uma inspeção posterior confirmar `effective_status=available`.

Uma reconciliação concluída emite `servers-manager.registry.reconciliation_completed` para a Central de Logs por MC-LOGS-02, com tipo, hash do ID local, operação e estado. Não inclui ID de conta, IDs Registry, metadados do recurso ou dados sensíveis. O Core Registry também audita o registo/validação e as relações.

## Limites e proteção contra duplicação

- Não se altera `provider_epoch`, status ou tabelas do Core/Registry.
- Não se chama o reconciliador global no fluxo direcionado.
- O Registry conserva a referência antiga como histórica/inacessível e o provider grava a nova identidade na sua própria referência local para a conta escolhida.
- Repetição é protegida pela outbox por recurso/conta e pelo upsert idempotente do Registry. A recuperação é recusada se qualquer conta tiver uma operação pendente no mesmo objeto de inventário, impedindo que a tentativa por conta selecione a tarefa de outra conta.
- Recursos que não estejam em `development` com nome marcado como synthetic/test, recursos revogados/inativos, contas sem associação e estados diferentes de `provider_epoch_mismatch` falham fechadamente. O acesso administrativo permanece Superadmin-only e com CSRF.

## Estado DEV antes da recuperação

Foi verificado por MC-DEVOPS-01 que o Core ativo é `atlas-mc-registry-state-01c-abc1789`, health 200 e Servers Manager 1.5.10 ativo. A validação efetiva dos recursos sintéticos B e a confirmação de que as referências A permanecem inalteradas devem ser registadas após instalar esta versão. A inspeção em si não altera recursos.
