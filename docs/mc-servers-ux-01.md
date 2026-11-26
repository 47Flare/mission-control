# MC-SERVERS-UX-01 — handoff DEV

Plugin: `servers-manager`
Versão candidata: `1.5.2`
Wheel: `47flare_servers_manager_plugin-1.5.2-py3-none-any.whl`
SHA-256: `cfa8481c2e142366e05cdfc0be5bbccdcd5afe712c60b1f7f94df68048a2ad26`
Contratos usados: Plugin Contract `1.0`, Core API `1.1.0`, Resource Registry `v1`
Core de teste: `feature/atlas-admin-plugin-contracts` em `c833ac3c9d2044dc19c70b726329209682408dad`

## Alteração

As páginas de lista, detalhe, formulários e erros esperados herdam agora o template host-owned `client_base.html`, seguindo o padrão de páginas integradas do Mission Control. O host fornece CSS base, tema, idioma, dock, menu e pesquisa; a navegação do plugin continua a vir de `PluginContext` e do catálogo autorizado do shell. O CSS do package fica limitado aos componentes de inventário.

Os filtros, pesquisa, handlers, autorização Superadmin, CSRF, persistência e integração com Resource Registry não foram alterados. Não há alteração de schema ou migração.

## Validação

`tests/test_servers_manager.py`: 44 testes aprovados com o Core oficial e fixtures sintéticas. A prova de shell verifica as sete listagens, dock/pesquisa únicos, navegação autorizada, tema e erros HTTP 400/404. As provas existentes cobrem também filtros, CSRF, autorização, isolamento entre contas e operações Registry. Nenhum inventário real foi consultado ou modificado.

## Publicação e rollback

Instalar e ativar a wheel apenas pelo fluxo host-owned do Plugin Manager no Mission Control DEV; não editar o catálogo privado pelo plugin. Preservar a wheel `1.5.1` para rollback: `C:\Users\Montas\Documents\47flare\worktrees\artifacts\servers-manager-s051\47flare_servers_manager_plugin-1.5.1-py3-none-any.whl`, SHA-256 `d8237ae251a6c5c1db2bd2e37a1fa477db23cda666327cfa34d7ee15332c4ea4`. A reversão é reinstalar/aprovar a distribuição `1.5.1` e aplicar uma nova composição pelo mesmo fluxo host-owned. A 1.5.2 não altera dados, referências Registry nem schema; não requer migração de rollback.

A atualização DEV ainda requer que o responsável host instale a distribuição em ambiente controlado e a associe à fonte aprovada do Plugin Manager. A interface de estado do Plugin Manager não instala wheel nem altera o catálogo privado.
