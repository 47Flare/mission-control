# Maily M5 — associações e gestão contratual

## Implementado nesta versão

Maily 1.6.0 mantém o Plugin Contract v1.0 e Core API 1.1.0. Usa `core.plugin_storage`, `core.account_context`, `core.account_directory`, `core.service_entitlements`, `context.resources.own_services()` / `resolve_service_id()` e `core.dns_resolver`, conforme as portas já aprovadas pela fonte estática Maily do Core.

- As associações de domínio e caixa são explícitas, isoladas por conta, revogáveis e auditadas. A reatribuição de um recurso ainda ativo é recusada; uma associação revogada não é reativada implicitamente.
- O inventário do Stalwart é somente leitura. O cliente vê apenas domínios associados e caixas com associação ativa explícita.
- Os tetos são lidos do contrato `core.service_entitlements`: `mailboxes` em `count` e `storage` em `bytes`. Utilização, quota alocada e limite contratado são apresentados separadamente. Limites ausentes ou inválidos bloqueiam escrita.
- A migração v2 só acrescenta metadados/tabelas privadas do Maily. Não altera caixas, domínios, quotas ou dados do Core.
- Os gates de criação, alteração e eliminação remotas continuam desligados. Diagnóstico JMAP, consulta de inventário, DKIM e DNS são operações de leitura.

## Publicação e gates operacionais

A publicação desta versão exige instalar a wheel no venv do Core DEV e reiniciar o serviço modular através do procedimento de release preservada. A fonte estática Maily do Core já declara o nome da distribuição, entry point e portas aprovadas; a lista de plugins instaláveis em `instance/plugins.json` é um catálogo adicional e não é necessária para essa fonte.

O catálogo de serviços de contas é distinto do catálogo de plugins. A entrada `maily.email` tem de ser confirmada na administração autenticada do Core; este pacote não cria serviços nem associa clientes automaticamente. Os formulários administrativos só associam um serviço ativo que `own_services()` devolver para o contexto autorizado.

Não foi criado serviço nem associação de cliente por acesso direto à base de dados. As operações requerem uma sessão Superadmin legítima e CSRF do Core. Não guardar sessões ou credenciais neste pacote.

## Evidência de validação

Os testes sintéticos exercitam migração idempotente, projeção do inventário, isolamento, associação/revogação de domínio e caixa, Resource Registry, auditoria, limites contratuais e gates de escrita. A validação autenticada e publicação DEV devem ser registadas no relatório da release após execução real; os testes locais não demonstram estado instalado.

## Bloqueio verificado no Core DEV — 17-11-2026

A wheel 1.6.0 foi construída offline e a suite focada passou. A publicação foi iniciada e abortada antes do reinício/migração quando o loader Core devolveu zero fontes e `resolve_installed_plugin()` rejeitou Maily com `plugin package is shadowed, duplicated, or outside its distribution`.

Artefacto final local: `C:\Users\Montas\Documents\47flare\release-lab\maily-1.6.0\47flare_maily_plugin-1.6.0-py3-none-any.whl`, SHA-256 `5e6390f9cd0a7aa35a3cc8d405df60979c8dc2eb9e5f70569a6cb66d5e1ffd8f`.

A mesma wheel final está preservada no CT em `/opt/47flare-core-standalone/private-backups/maily-m5-20261117T1748Z/47flare_maily_plugin-1.6.0-m5-final-py3-none-any.whl`, com o mesmo SHA-256. A wheel `47flare_maily_plugin-1.6.0-py3-none-any.whl` no diretório de backup é apenas a primeira candidata do preflight, anterior à revisão adicional dos limites; não foi aplicada nem executada.

A release que passou a ativa durante a operação é `atlas-resource-registry-admin-context-ffcb0ea`. O seu `app/maily` contém a versão 1.4.9; o venv continha a distribuição 1.5.0. São duas raízes importáveis chamadas `maily` (`app/maily` e `venv/lib/python3.11/site-packages/maily`). O loader verifica ambas por segurança, pelo que a distribuição aprovada não pode ser carregada a partir desta composição.

Para preservar o estado, foi restaurada a wheel 1.5.0 no venv, sem reiniciar o Core nem executar a migração v2. A cópia de segurança consistente da store privada ficou em `/opt/47flare-core-standalone/private-backups/maily-m5-20261117T1748Z/`; integridade `ok`, esquema pré-migração v1. A wheel anterior 1.5.0 e as duas candidatas 1.6.0 ficaram preservadas nesse diretório. Nenhum pedido foi enviado ao Stalwart.

A correção necessária pertence à composição/empacotamento do Core: retirar a raiz legacy `app/maily` do caminho importável da aplicação modular e adaptar os shims legacy que dependam dela, ou publicar uma composição de fonte Maily com um módulo top-level exclusivo e correspondente allowlist. Não enfraquecer `_check_no_shadowing()` nem ignorar RECORD/allowlist. A mudança tem de ser testada no Core antes de voltar a instalar a 1.6.0. A alteração não foi feita nesta branch de plugin.

O catálogo de serviços `maily.email` e a página autenticada Superadmin não puderam ser confirmados: a sessão Chrome disponível responde `401 Unauthorized`. Não se editou a base de dados do Core nem se criaram serviços ou associações sem essa autorização autenticada.
