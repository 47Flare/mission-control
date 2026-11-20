# Atlas SQL Signon — correção de Host partilhado

## Publicação DEV

- Release: `atlas-signon-shared-host-fix-3b75be7`
- Código: commit `3b75be723b36e79b916f8a420ba8ee4871320fd3`
- Branch: `atlas/signon-400-diagnosis-20261120`
- Release anterior preservada: `atlas-signon-handoff-diagnostics-bf05676`
- CT alterado: apenas CT 47000
- SQL Manager mantido: 0.7.1

## Causa confirmada

Para o pedido correlacionado `370df656b10e8e57020c50a0`, a auditoria do Core registou `handoff_created`. O Gateway registou `gateway_handoff_rejected`, target `sql-manager.database`, motivo `gateway_host_unmatched`.

A falha estava na nova instrumentação: ela exigia exatamente um target configurado por hostname (`len(host_targets) == 1`). O Core configura deliberadamente `sql-manager.database` e `atlas.synthetic-demo` no mesmo `https://core.47flare.com`. Como o target e o caminho do pedido já tinham sido resolvidos por `target_for_request()`, a rejeição foi causada pela contagem de dois targets válidos no mesmo hostname, não por host desconhecido.

## Correção

A validação agora exige que o Host corresponda a pelo menos uma origem fixa permitida; a combinação de Host configurado e path base seleciona unicamente o target. Targets no mesmo hostname deixam de ser confundidos com um Host não autorizado. Paths ambíguos continuam recusados. Não foram alterados configuração Caddy, CSRF, CSP, mTLS, autorização ou SQL Manager.

## Validação e rollback

- 45 testes focados passaram. O cenário de regressão contém dois targets com a mesma origem pública e paths diferentes; o handoff SQL prossegue, enquanto reutilizar a sessão Gateway no target demo recebe HTTP 401.
- Preflight real passou; SQL Manager 0.7.1 Desired/Applied ativo, composição `4c5821da288543b68784de2d65aaba59`.
- `/core/health` HTTPS 200; `/application-gateway/demo/health` HTTPS 200; unidades Core e Gateway ativas.
- Backup privado: `/opt/47flare-core-standalone/private-backups/atlas-signon-shared-host-fix-20261120T234131Z/`. Seis SQLite copiadas pela API Online Backup, todas com `integrity_check=ok` e zero violações de foreign keys.
- `rollback.sh` no backup, modo `0700`, validado com `bash -n`, aponta para a release anterior e não foi executado.

O handoff e a execução de `SELECT` através do phpMyAdmin ainda precisam de validação real após esta correção.
