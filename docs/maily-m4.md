# Maily 1.5.0 — M4 operacional

Data: 2026-11-17
Branch: `agent/maily-plugin`
Commit local e publicado na branch: `e4b96ff` (push normal a partir de `981c794`).

## Alterações

- O inventário JMAP consulta a capacidade administrativa anunciada e inclui assinaturas DKIM com projeção pública; nunca solicita nem expõe `privateKey`.
- O diagnóstico DNS compara valores esperados da zona com um resolver fornecido pelo Core. Sem `core.dns_resolver`, apresenta `not verified`; o plugin não contorna a fronteira do Core com sockets DNS ou DoH próprios.
- A página de detalhe de domínio é suportada na composição Core, com contas, limites, DKIM, estado DNS e navegação oficial modular quando o shell é fornecido.
- Leitura JMAP e create/update/delete possuem gates separados, todos fechados por omissão. A ativação, inicialização e consultas do inventário não escrevem remotamente.
- Versão dos manifests e distribuição: 1.5.0. Dependência runtime: `dnspython>=2.9.2,<3`.

## Validação local

- Integração Maily: 144 testes, 7 skipped; os restantes passaram.
- Wheel: `47flare_maily_plugin-1.5.0-py3-none-any.whl`.
- SHA-256: `4af6723580ab7256a56561f619480670cc6472a2752be957c9d6b91c04efecf2`.
- Metadados da wheel incluem Flask, requests e dnspython.
- `git diff --check`: passou.
- `unittest discover` integral não produziu sumário e terminou anormalmente após cerca de 30 segundos no executor; não é declarado como aprovado.

## Verificação do Atlas DEV (CT 47000)

Leituras executadas em 2026-11-17:

- `47flare-core-standalone.service`: `active/running`.
- Release ativa: `atlas-sql-manager-f7a5cfe`.
- Distribuição já instalada: Maily 1.4.9.
- O catálogo privado não tem entrada Maily; nenhuma wheel 1.5.0 foi encontrada no diretório de release.
- O catálogo atual autoriza `core.plugin_storage`, `core.account_context` e `core.account_directory` a outros plugins. `core.service_entitlements` está aprovado para `sql-manager`, não para Maily.
- Não foi encontrada a porta `core.dns_resolver` no código da release ativa.

A publicação DEV não foi efetuada: falta aprovação host-owned de uma nova fonte Maily/wheel e dos port keys no catálogo privado. A autorização desta missão para publicar o plugin não autoriza contornar a allowlist de capacidades do host. Também não foram criados backups operacionais, pois nenhuma instalação foi iniciada. A release 1.4.9 permanece inalterada.

## Continuação necessária no host

1. Rever e aprovar a wheel e a compatibilidade/migration 1.5.0 pelo procedimento de instalação de plugins do Core.
2. Aprovar para `maily` os port keys efetivamente usados pelo manifesto: `core.plugin_storage`, `core.account_context`, `core.account_directory`, `core.service_entitlements` e quaisquer outros requeridos após auditoria do factory/runtime. Não adicionar `core.dns_resolver` sem implementar e rever a porta no Core.
3. Tirar e verificar backups consistentes das SQLite operacional e de estado, preservar release e rollback, instalar offline sem dependências/scripts, atualizar o catálogo privado, ativar pelo Plugin Manager e reiniciar somente o Core.
4. Validar sessão autenticada, health, shell/nav, rotas, estado de lifecycle, migrações e isolamento; confirmar as operações remotas de escrita continuam desativadas.

Escritas reais ao Stalwart não foram executadas. Não foram criados domínios, mailboxes, aliases, listas, chaves DKIM ou registos DNS reais.
