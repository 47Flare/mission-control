# Atlas DEV — checkpoint SQL Manager / phpMyAdmin

**Data do registo:** 22-11-2026
**Último checkpoint do código funcional:** `atlas-sql-signon-checkpoint-20261121-7fd62cb`
**Commit:** `7fd62cb88f9a363b222eb3adee876c653d2afd40`
**Release Core funcional antes da automação:** `atlas-gateway-json-fd14741-20261121T152153Z`
**Candidata de automação atualmente ativa:** `atlas-dev-test-agent-automation-832568a-20261122`

Este documento preserva o estado funcional observado e as causas/correções que permitiram chegar ao phpMyAdmin e executar a consulta de validação. Não contém credenciais, cookies, receipts, certificados nem dados de clientes.

## Checkpoint funcional

Na sessão sintética SQL-LAB-A, o fluxo de lançamento abriu o phpMyAdmin através do SQL Manager. Depois da correção da resposta AJAX do Gateway, a página deixou de ficar em carregamento e o separador SQL abriu. O operador executou a consulta de leitura `SELECT 1 AS ok, DATABASE() AS db;`; o phpMyAdmin apresentou um resultado com uma linha. O valor das colunas não foi copiado para este registo.

Isto comprova o handoff, a chegada à interface autenticada e uma consulta de leitura no laboratório. Não comprova ainda escrita, isolamento A/B completo, revogação durante sessão, expiração ou limpeza de leases.

## Problemas encontrados e resoluções

1. **Origem opaca no lançamento.** O POST subsequente chegava com `Origin: null` por causa da política de referrer aplicada ao fluxo intermédio. A resposta de lançamento passou a definir uma política específica compatível com o POST, mantendo a rejeição de origens opacas e a validação CSRF.
2. **Exchange de handoff rejeitado.** O endereço configurado para redemption incluía o caminho final, que o cliente voltava a acrescentar. A origem do Core foi normalizada para a raiz esperada; o exchange mTLS passou a redimir o handoff.
3. **Claims reais versus contrato.** O Core acrescentava três campos de binding aos claims operacionais documentados. O parser do SQL Manager foi atualizado para aceitar apenas a forma normativa ou a forma completa com essa tripla validada; campos extra ou bindings divergentes continuam a ser recusados.
4. **Contexto do provider SQL.** O adaptador host-owned passava um resolver com assinatura incompatível com o provider multi-servidor. Foi substituído por um resolver que implementa as operações de seleção de servidores por conta.
5. **Sessão Signon/PHP.** O SignonScript não recuperava de forma correta a sessão Atlas privada quando a sessão PMA já estava aberta; o `save_path` herdado podia apontar para o diretório errado. A implementação passou a selecionar a sessão Atlas pelo cookie próprio, aplicar o diretório privado validado e restaurar integralmente a sessão PMA. A gravação da lease passou também a atualizar `last_activity`.
6. **Página phpMyAdmin presa em “A carregar…”.** O proxy Flask mantinha o `Content-Type: text/html` criado ao construir a resposta e acrescentava `application/json`, além de poder reutilizar um `Content-Length` do upstream gzip já descomprimido. O Gateway passou a emitir um único tipo de conteúdo correto e a calcular o comprimento com o corpo transmitido. A UI e o separador SQL abriram depois desta correção.

Os diagnósticos de produção foram sanitizados; não se guardaram bodies, passwords, cookies, tokens ou SQL além da consulta pública de validação acima.

## Regressão e retorno

Para voltar ao snapshot de código funcional antes da automação DEV, criar uma worktree detached no commit `7fd62cb88f9a363b222eb3adee876c653d2afd40` ou usar a tag `atlas-sql-signon-checkpoint-20261121-7fd62cb`. O estado mais recente da branch contém ainda a automação DEV Test Agent e não deve ser usado como substituto do checkpoint quando se pretende reproduzir apenas o estado anterior.

No CT 47000, a primeira tentativa de publicar a automação DEV foi revertida automaticamente após um health check imediato responder 502. A causa foi o check sem período de aquecimento: numa segunda aplicação, com polling, a release candidata estabilizou. O Core ficou ativo, `https://core.47flare.com/core/health` devolveu 200 e a rota machine-only sem credencial devolveu 401 (confirmando que está montada e protegida).

O pedido autenticado de catálogo ainda devolve 401 genérico. A comparação em memória confirmou que o token local corresponde ao hash da política host-owned. A configuração Caddy adaptada no CT 47001 tem um `reverse_proxy` para o vhost Core que remove explicitamente `Authorization`; isto explica o 401 no endpoint machine-only. A configuração não foi alterada: é partilhada e requer uma exceção de forwarding estritamente limitada a `/internal/dev/test-automation/v1/*`, preservando a remoção nos restantes percursos. Não foram criadas contas/utilizadores nem realizadas operações SQL por esta API. A funcionalidade DEV Test Agent não deve ser considerada validada até corrigir esse percurso, confirmar autenticação machine e completar login normal e operações A/B.

Backup consistente da tentativa encontra-se preservado no armazenamento privado host-owned, separado do Git. Inclui release anterior, drop-ins, registo do target e cópias SQLite online verificadas (`integrity_check=ok`, sem violações de foreign keys). O artefacto candidato da automação tem SHA-256 `31c66fe1efe30ac79a6d5e0c7baeadf53493167cb05184287e27722317dc6a44`; não contém segredos. A candidata foi extraída em diretório de releases, mas não ficou ativa. A política e a credencial machine DEV permanecem fora do Git e devem ser preservadas/revogadas apenas pelo fluxo administrativo host-owned.

## Histórico Git da automação DEV

- Base correspondente ao runtime/checkpoint: `7fd62cb88f9a363b222eb3adee876c653d2afd40`.
- Implementação da API escopada: `5307cc7`.
- Correção do cliente de login para o fluxo oficial Atlas: `618c98b`.
- Credenciais de teste aleatórias geradas por execução: `ff64b786e16bf431db78b27e88b678a85abbbbd7`.
- Branch de integração publicada: `atlas/dev-test-agent-automation-20261122`.

A API exige ambiente DEV explícito, configuração host-owned e identidade de máquina scoped; não cria sessões. Os clientes de teste submetem o formulário de login normal e recebem cookies apenas da resposta normal do Core. O acesso é limitado a contas/utilizadores sintéticos e os eventos usam os serviços administrativos/auditoria existentes.

## Estado funcional ainda por validar

Antes de considerar fechada a missão de autonomia e E2E, falta resolver o 401 da chamada machine-authenticated, criar as identidades sintéticas por API, e completar SQL Manager: operações de escrita no MariaDB descartável CT 47003, isolamento A/B, revogação, expiração, limpeza de leases e limpeza apenas dos recursos criados pela jornada.

Não alterar CT 247 nem serviços reais.
