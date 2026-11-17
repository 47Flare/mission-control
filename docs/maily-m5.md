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

## Evidência validada no Atlas Core DEV — 17-11-2026

- Release ativa: `atlas-maily-package-collision-f55c445`; serviço `47flare-core-standalone` ativo. A distribuição publicada é `47flare-maily-plugin 1.6.0`; `pip check` não reportou dependências quebradas.
- A sessão Chrome existente foi observada no Plugin Manager e na rota `/dashboard/email`. O Maily mostra `Desired: Active`, `Applied: Active`, `Compatible Version: 1.6.0`. Os outros plugins listados também mostram estados Active/Active.
- A rota autenticada consultou JMAP e apresentou somente contagens no resumo: 14 domínios, 20 caixas observadas. Totais apresentados: 46 170 898 432 bytes de quotas atribuídas e 2 852 583 331 bytes utilizados. A configuração está acessível e a resposta usa estado disponível.
- O detalhe do domínio sintético `maily-test.47flare.com` consultou JMAP, trouxe zero listas de distribuição e duas assinaturas DKIM ativas. Os detalhes de DNS público ficaram `lookup_unavailable` nas consultas MX, SPF, DMARC e DKIM; a zona esperada foi lida do Stalwart. Não se copiaram chaves para esta documentação.
- A release ativa inclui `core.dns_resolver` na fonte estática de permissões Maily e injeta essa porta. Mesmo assim, o detalhe do domínio de teste apresenta `lookup_unavailable` em MX, SPF, DMARC e DKIM. A exceção original do Core DNSResolver está sanitizada pela porta; o código exato requer logs host correlacionados ou verificação autenticada no Core que registe somente o código `DNSResolverError` e contagens. Não se deve alterar DNS público para contornar este estado.
- O manifesto declara `maily.email`, e o Plugin Manager mostra esse serviço como reconhecido pelo plugin. O catálogo standalone `instance/plugins.json` tem cinco outras fontes e não contém entrada Maily; o plugin ativo é carregado pela fonte estática. A API publicada de catálogo não oferece `service_key`, embora a store Core o suporte; serviços criados pela UI/API pública recebem um ID `custom-*`, não `maily.email`. É necessária uma extensão administrativa oficial do Core para criar um item com `service_key=maily.email` e associá-lo a uma conta, ou a UI existente que já suporte esse contrato. Não foi feita qualquer escrita administrativa nesta missão. Sem esse serviço, os formulários Maily não apresentam escolhas elegíveis.
- Os formulários de associação e revogação estão presentes. Não foram submetidos na sessão real porque os recursos observados incluem contas reais e o utilizador proibiu associações sem autorização explícita. Revogação, isolamento entre contas, uso de `own_services()` / `resolve_service_id()` e limites `mailboxes/count` e `storage/bytes` foram exercitados apenas por testes sintéticos.
- Os gates de escrita real permanecem fechados no código. Nenhuma mutação remota foi enviada.
- Validação local focada: 132 testes aprovados entre isolamento/associações/quota, DNS, plugin/lifecycle, catálogo de fontes, settings/JMAP e gates de escrita.

Instalação e inventário estão funcionais no DEV. O encerramento integral da M5 continua condicionado a explicar o erro do resolver DNS e a provisionar associações explícitas de serviço e limites contratuais para contas autorizadas. Não há evidência de falha de instalação nem de falha da API JMAP.
