# MC-SFTP-ENTITLEMENTS-04 — Resultado DEV

Data da verificação: 2026-11-28

## Contrato da capacidade

O pedido de adicionar `core.service_entitlements` ao `manifest.json` não é
compatível com o contrato oficial. `port_keys` é uma autorização host-owned da
`PluginSource`/catálogo privado; o manifesto do plugin não pode aprovar uma
porta para si próprio. O Core v1 documenta isso em
`docs/core/DISTRIBUTION_CONTRACT_V1.md` e
`docs/core/PLUGIN_HOST_CAPABILITIES_V1.md`.

A verificação administrativa da composição DEV confirmou que
`sftp-manager` já tem `core.service_entitlements` na allowlist host-owned e que
a porta está efetivamente concedida. O estado oficial indicou Core e worker
ativos, health 200, SFTP Manager 0.3.0 ativo/aplicado, release
`atlas-mc-client-access-ux-02-88631d2` e composição `b224646cf7bd`. Não é
necessária alteração host-owned adicional, alteração de política ou wheel para
declarar esta porta. A capacidade não deve ser acrescentada ao manifesto.

## Conta sintética A e binding

Na interface administrativa oficial, a conta sintética A tem o serviço
`SFTP Manager DEV Test 20261127` ativo e o pacote
`SQL Lab Synthetic Package 20261117 v1` ativo. A relação Registry entre
`SFTP synthetic agent anchor A 20261127` e `SFTP synthetic hosting A 20261127`
está ativa. O SFTP Manager mostra esse alojamento como **Disponível**, com
endpoint `192.168.1.101:2223` e zero acessos ativos. O alojamento sintético
separado sem binding continua a aparecer como **Não configurado**.

O pacote atribuído à conta A contém apenas permissões `sql-manager:*`. Os
limites técnicos visíveis são `sql-manager.sql.databases=3` e
`sql-manager.sql.sql_users=3` (unidade `count`). Não contém a permissão
`sftp-manager:create` nem um limite
`sftp-manager.access.max_accesses`. Portanto, apesar do serviço SFTP ativo e
do binding operacional válido, a conta A **não tem entitlement para criar um
acesso SFTP**.

## Testes e publicação

- Verificação host-owned da porta: aprovada e já aplicada.
- Verificação pela UI da associação de serviço, pacote, binding Registry e
  endpoint: concluída.
- Criação de chave pelo Dashboard: não tentada; a conta não satisfaz o
  entitlement do Core.
- Ligação OpenSSH/SFTP, upload, download, isolamento entre portas e revogação:
  não executados, porque não há credencial autorizada emitida pelo Dashboard.
- Não foi alterado o manifesto, plugin, Core, pacote da conta, grants, agente,
  CT 47001 ou endpoint. Nenhuma wheel foi construída ou publicada; o artefacto
  0.3.0 permanece instalado.

Para desbloquear os testes, a configuração administrativa normal da conta A
tem de atribuir um pacote cuja versão permita `sftp-manager:create` e declare
`sftp-manager.access.max_accesses` com valor pelo menos 1 e unidade `count`.
O utilizador da conta que opera o formulário também precisa do grant individual
correspondente, se ainda não o tiver. Isso é uma alteração de entitlement/grant
da conta sintética, não uma autorização host-owned para o plugin; não foi feita
nesta missão para não alterar a política de acesso sem instrução.

## Git

Este relatório pertence à branch de tarefa `feature/sftp-entitlements-04`,
criada a partir do commit existente `b1e55f2d74147ab07ff9472a0be7cfde1383b057`.
