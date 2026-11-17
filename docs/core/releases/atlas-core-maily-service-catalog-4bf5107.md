# Atlas DEV — serviço declarativo e integração Maily M5

## Release

- Release ativa: `atlas-core-maily-service-catalog-4bf5107`.
- Commit de código: `4bf5107786e834be5f4a5719bd6555ebc5d49d5d`.
- Branch: `feature/atlas-maily-package-collision`.
- SHA-256 do arquivo standalone: `223aac7dca6852bab68d5b417d45396bd15e552cda42ca02f95a40375445334c`.
- Release anterior preservada: `current-rollback-atlas-core-maily-service-catalog-4bf5107` → `atlas-maily-package-collision-f55c445`.
- A distribuição Maily 1.6.0 e o catálogo privado do host não foram alterados.

## Correção do catálogo de serviços

`POST /api/v1/core/services` aceita agora `service_key`. O Core exige um
`plugin_id` disponível e uma chave declarada no manifesto do mesmo plugin
ativo e aprovado pelo host. A unicidade continua imposta pela store. `PATCH`
preserva campos omitidos e não permite alterar a chave declarada nem transferir
a sua propriedade para outro plugin. A associação do serviço a uma conta é uma
operação separada e explícita; a store mantém autorização e auditoria e o
resolver `core.service_entitlements` devolve apenas uma associação ativa do
plugin correspondente.

Não foram criados serviços, pacotes, associações ou permissões para contas
operacionais. O fluxo completo foi exercitado por HTTP no harness Superadmin
sintético: registo de `maily.email`, duplicado recusado, associação a conta
sintética, ativação da associação, resolução do entitlement, chave forjada
recusada, tentativa de transferência recusada e atualização parcial preservando
chave e proprietário.

## Diagnóstico DNS Maily

O contrato entregue pelo Core é `resolve(name, record_type) -> list[str]`,
compatível com o chamador Maily. Consultas públicas reais feitas a partir do
CT 47000 resolveram MX/TXT/DMARC de `47flare.com`. Para o domínio de teste do
Maily, o resolver devolveu o erro sanitizado `dns_name_not_found` (NXDOMAIN),
um resultado DNS válido; não foi observado timeout, erro de rede ou falha do
provider. A versão consultada do Maily reduz qualquer exceção a
`lookup_unavailable`, descartando o código `.code`. A correção necessária é
no consumidor: mapear apenas o código permitido `dns_name_not_found` para
resposta vazia/ausência de configuração e preservar timeouts e indisponibilidade
como falhas. O handoff técnico está em
`docs/core/maily-m5-core-handoff-2026-11-17.md`.

Não houve alterações a DNS público, Stalwart, credenciais ou código funcional
Maily.

## Backup e rollback

Antes da troca de código foi criado o backup privado:

`/opt/47flare-core-standalone/private-backups/atlas-service-catalog-4bf5107-20261117T191959Z`

Inclui 10 bases copiadas pela SQLite Online Backup API e cópias privadas da
configuração/dados auxiliares. As dez bases passaram `integrity_check=ok` e
`foreign_key_check` sem violações. O diretório e os ficheiros têm permissões
privadas; manifesto e hashes por ficheiro permanecem no host, fora do Git.
Não houve migration nem alteração de schema.

Rollback de código: apontar atomicamente `current` para a release preservada
indicada acima e reiniciar apenas `47flare-core-standalone.service`. Manter as
bases atuais; não restaurar o backup sobre escritas posteriores.

## Validação operacional

- Unidade standalone ativa após restart; listener TCP 18770 presente.
- HTTPS `/core/health`: **200**, com validação TLS normal.
- `GET /api/v1/core/services` sem sessão: **401**.
- Estado persistido do Plugin Manager após restart: Core2 Reference, Domain
  Watcher, Maily, Servers Manager, SFTP Manager, SQL Manager e Ticker mostram
  Desired=Applied ativo.
- O teste sintético de associação confirmou a resolução do entitlement
  `maily.email`. Nenhum entitlement real foi criado.
- Regressão focada Core/administração/entitlements/Registry/DNS/composição/auth:
  **104 testes aprovados**.
- A suite completa do repositório não foi executada nesta publicação; a rota
  alterada foi coberta pela regressão focada acima.
- Não foi usada uma sessão Superadmin real para criar serviço: a validação da
  escrita utilizou o cliente HTTP de teste autenticado e CSRF reais do harness.

