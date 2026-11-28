# MC-SFTP-REPOSITORY-FIX-01

## Causa

O fluxo oficial do SFTP Manager chama `finish_create(access_id, result)` depois
de o agente confirmar a instalação da chave. O router host-owned por perfil
não incluía `finish_create` na allowlist de operações encaminhadas por
`access_id`, pelo que devolvia `AttributeError` e deixava o registo em
`pending`, apesar de a chave poder estar ativa no agente.

## Correção

O router encaminha agora `finish_create` pelo mesmo mecanismo dos restantes
métodos por acesso. Só despacha quando exatamente um repositório conhece o
`access_id`; zero ou múltiplas correspondências falham fechadas sem mutação.
Não há alteração ao plugin, ao agente, ao `demo6-dev` ou ao seu repositório.

## Validação

`tests.test_sftp_manager_host`: 20 testes executados, 19 aprovados e um
ignorado porque este ambiente Windows não permite criar o symlink usado pelo
teste de segurança de caminhos. Inclui regressão de dispatch ao perfil correto
e recusa de IDs inexistentes/ambíguos. `py_compile` e `git diff --check`
passaram.

## Reconciliação operacional

A operação sintética pendente tem de ser retomada pelo fluxo oficial com a
mesma operação idempotente. Confirmar `active` no Core e, em seguida, revogar
pela interface SFTP Manager. Até essa revogação, tratar a chave como válida.
Não repetir criação com chave/operação novas nem editar armazenamento do Core
diretamente.
