# Maily M6.1 — backend administrativo modular

## Release candidata

- Plugin: `47flare-maily-plugin` 1.6.2.
- Branch: `agent/maily-plugin`.
- Base de trabalho: `374f21a`.
- Core API: 1.1.0; Plugin Contract: 1.0; Resource Registry: 1.
- Distribuição: `47flare_maily_plugin-1.6.2-py3-none-any.whl`.
- SHA-256: `88e0747077d2925b9833213e1e2dfcecd6c0940a201f51aac0e1b15673680561`.

## Alterações

Em composição modular, o diário e o estado operacional usam exclusivamente `core.plugin_storage`. A autorização deriva a identidade e a conta do contexto emitido pelo Core, confirma a permissão por operação, obtém o serviço `maily.email` através de `own_services()`/`resolve_service_id()`, e verifica associações ativas no armazenamento privado e no Resource Registry. Os entitlements `mailboxes/count` e `storage/bytes` são reconciliados com o inventário antes de uma operação. A autorização é repetida imediatamente antes da chamada remota e a reserva concorrente evita ultrapassar limites.

As migrações do diário são transacionais, versionadas e idempotentes. A versão 3 acrescenta o vínculo imutável de cada operação ao escopo Core. Dados de autenticação remota não são escritos no diário. As rotas de operações administrativas preservam o adaptador JMAP 1.1.0 e não usam tabelas internas do Core. Os caminhos legacy permanecem apenas para a composição standalone/laboratório; não são usados na composição Atlas modular.

O gate é de escopo por recurso e ação, com configuração vazia por omissão. A configuração publicada mantém todas as operações remotas de escrita desativadas. Não foram enviados comandos de escrita ao Stalwart, nem alteradas credenciais, permissões, contas, domínios ou quotas reais.

## Validação

- 174 testes relevantes passaram, incluindo 36 subtestes, em 17,50 s.
- `pip check` não encontrou dependências quebradas.
- Os testes exercitam autorizações, revogações, isolamento, limites, reservas concorrentes, diário/idempotência e operações JMAP simuladas.
- A roda foi construída com ferramentas de build bloqueadas e validada pelo SHA-256 acima.

## Publicação DEV e rollback

A instalação da 1.6.2 no Atlas DEV e a validação pós-restart serão registadas nesta secção após a publicação. O backup pré-publicação preparado em CT 47000 é:

`/opt/47flare-core-standalone/private-backups/maily-m6.1-pre-20261117T2121Z`

Contém cópias SQLite consistentes, `plugins.json`, o armazenamento privado Maily e a wheel 1.6.1 para rollback. A pasta tem modo `0700`; a wheel de rollback tem SHA-256 `65df0f98adaa9daf332db801d9606c53231dcce24106102d65a71d3f3599a139`.

Para rollback do plugin, reinstalar essa wheel em modo offline na venv do Core, restaurar apenas o snapshot do armazenamento privado Maily se a migração v3 tiver sido aplicada, e reiniciar apenas `47flare-core-standalone.service`. Não restaurar bases de dados partilhadas como parte de um rollback isolado do plugin.
