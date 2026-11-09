# G48 — Relatório de integração do Inter

## Resumo executivo

- Base congelada G47: `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9` (`integration/g47-sinfonia`); a branch G47 não foi alterada.
- Integração: `integration/g48-convergencia`, worktree `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-inter`.
- A G48 fecha funcionalmente duas leituras ausentes na shell modular: `GET /dashboard/domains` e `GET /dashboard/incidents/<id>`, com dados sintéticos e autorização Superadmin.
- A ativação de monitorização é opt-in e fechada por omissão; requer modo de laboratório e provider sintético explícito. Não liga SSH, rede ou serviços operacionais.
- A política foi corrigida para `admin:monitoring-view`; cliente e delegado recebem 403 mesmo com grant genérico `monitoring:view`, sem chamadas ao provider.
- A política de renovação de sessão modular foi alinhada com a legacy: duração absoluta de quatro horas e sem refresh passivo a cada pedido.
- O adapter SQLite atómico de OAuth state e o binding de sessão continuam confinados a fluxo laboratorial/injetado; o callback operacional não foi ligado a esta store.
- Suite G48: 750 executados, 733 aprovados, 17 ignorados, zero falhas/erros. Os ignorados não contam como aprovados.
- Paridade total continua `equal=false`; ficam 16 lacunas reais no inventário G47, além de métodos, policies e rotas adicionais que não foram dados como resolvidos.
- Não houve push, publicação, acesso a CTs, serviços reais, Google, Stalwart ou MariaDB.

## Base e proveniência

HEAD congelado G47 e todas as worktrees G48 começaram em `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9`. A G48 criou branches/worktrees independentes para Inter, Forge, Vega, Aegis, Nexus e Prism. O inventário pré-delegação está em `G48-BASELINE-INVENTORY.json` e `.md`.

| Frente | Branch de origem / HEAD final | Integração local | Âmbito incorporado |
|---|---|---|---|
| Forge | `feature/g48-core-session` / `920b842097a91cc8fcbe6684648a7c54b99d57fb` | `242f10bec4016d318703cdf1252ec61fbcc907fa` | Política comum de sessão e testes de renovação/expiração. |
| Aegis | `feature/g48-oauth-state` / `429b2f3b590b640c8aafa93a09c10eef0abd20d3` | `ec18fd94661f1c59228348c012673b4dc97c1b26` | Store SQLite de uso único e adapter vinculado à sessão, exclusivamente laboratorial. |
| Nexus | `feature/g48-module-composition` / `b1c91ffffe72120e5806f820bfcd33845c83a2a3` | `bf1009e4cba1f170dcfcbc45b3a8beea4a1e6931`, `361a2100a76ddf60e77b13973f8cca5b2767e9a0` | Módulo de leitura sintética, composição opt-in, `read_only` e correção Superadmin-only. |
| Vega | `feature/g48-dashboard-functions` / `8aaf43e8c70c1ffa17a9a8ea94e795b9e0fe013c` | `896c52ebabefd4e052c940677ca0cb2d89944cdc`, `b021e304f641c24b1cc88e4e74e6d11dff08b7b7`, documentação final em `f37f6c7` | Shell, catálogo/menu, templates e testes HTTP. Os blobs de monitorização coincidem com os corrigidos no Nexus. |
| Prism | `feature/g48-http-parity` / `8f6680845e66295169fc9c360f21651fd7962c36` | `f37f6c71ccd98f09bccaccac49821173e9b6e908` | Comparador de composição, evidência HTTP, matriz e fixtures G47 sanitizadas. |
| Seth | auditoria read-only independente | não aplicável | Auditoria da G47 congelada; GO condicionado apenas para laboratório, NO-GO para paridade integral/substituição e sem aprovação operacional. |

O Inter criou também os commits `0fe794ffe29ea7cbf56235b48545a33144658eeb` (inventário/ownership) e `97d5c2086e18ff7f0d3a74c4314f78c708456a63` (validação baseline e nota de auditoria). O commit G48 de composição e monitorização é `361a2100a76ddf60e77b13973f8cca5b2767e9a0`; a entrega de evidência/paridade está em `f37f6c71ccd98f09bccaccac49821173e9b6e908`.

## Alterações funcionais integradas

### Sessões — Forge

`core/dashboard.py` aplica a mesma política de sessão que o bootstrap legacy: lifetime absoluto de quatro horas, `SESSION_REFRESH_EACH_REQUEST=False`, mantendo valores que o host substitua explicitamente. Os testes G48 verificam que navegação passiva não renova cookie, que mutações e renovação explícita têm o comportamento previsto e que expiração, revogação, logout, troca de conta e CSRF permanecem controlados.

### Monitoring — Nexus, Vega e Inter

O módulo reutiliza templates e interfaces existentes; não replica os handlers mutáveis legacy. `include_legacy_monitoring` é um booleano explícito, falso por omissão. Para ativar o source, o host tem ainda de pedir o Dashboard legacy de composição, declarar `FLAREBO_LAB=1` e fornecer o port completo `legacy-monitoring-monitor`. O manager monta só as rotas GET autorizadas e a shell apresenta navegação conforme a policy.

A auditoria inicial encontrou uma falha de âmbito: `monitoring:view` podia ser concedida a cliente/delegado enquanto os dados do provider eram globais. Foi substituída por `admin:monitoring-view`, reservada a Superadmin no `LegacyAuthorization`. Testes com o autorizador real confirmam 403 para cliente e delegado mesmo quando têm `monitoring:view`; o provider não é chamado. A opção é de laboratório e não está ligada no runner normal.

### OAuth state — Aegis

Foi incorporada uma store SQLite laboratorial com transação atómica, expiração e consumo único, mais um adapter com binding à sessão para o contrato legado. Os testes usam provider falso, callbacks concorrentes em processos sintéticos, replay, duas sessões e auditoria sanitizada. A G47 continua a usar `SessionOAuthStateStore` no callback operacional; não há integração com Google nem declaração de OAuth operacional corrigido.

### Comparador e harness — Prism

O comparador inclui `probe` na chave de emparelhamento e separa presença de rota de evidência de conteúdo, autorização, CSRF e isolamento. Os snapshots estruturais G47 e a captura HTTP-base foram versionados como fixtures para que `dev/test.ps1` não dependa de `devdata` local. Os testes do harness repõem o provider/configuração global e restauram a SQLite sintética, evitando contaminar outros testes.

## Comparação antes/depois

### Baseline G47

| Medida | G47 |
|---|---:|
| Diferenças rota/método/endpoint | 52 |
| Diferenças de módulos/dependências | 16 |
| Diferenças seguras de configuração | 3 |
| Diferenças estruturais de policy | 0 |
| Estado global | `equal=false` |

As 52 linhas estavam classificadas individualmente: 20 dependências do harness, 6 aliases, 12 rotas de autenticação legacy, 10 linhas associadas a funcionalidades em falta, 2 substituições de laboratório e 2 revisões de autorização/CSRF. As classes estruturais não provam equivalência semântica.

### Captura G48 com monitoring opt-in

Foram comparados 102 casos sintéticos, com admin, client A, client B e delegate, nos dois bootstraps, usando as mesmas permissões, contexto, serviços e probes. O resultado HTTP foi: 75 inalterados, 3 mudanças de navegação, 2 resolvidos por status e conteúdo, 4 métodos montados sem conteúdo verificado e 18 recusas 403 esperadas para perfis não Superadmin.

| Resultado das 52 linhas originais | Linhas | Interpretação |
|---|---:|---|
| Resolvidas por HTTP e conteúdo | 2 | GET de domínios e GET de detalhe de incidente, Superadmin, HTTP 200 e marcador sintético. |
| HEAD/OPTIONS montados, conteúdo não verificado | 4 | Não contam como funcionalidades concluídas. |
| Lacunas reais restantes | 16 | 12 métodos/rotas de autenticação legacy e 4 POST de alertas/destinatários. |
| Intencionais (harness, aliases e laboratório) | 28 | Mantidas e justificadas; não foram removidas para reduzir números. |
| Revisão de policy ainda pendente | 2 | Quick actions/CSRF não alteradas nesta missão. |

Três linhas extra fora das 52 originais (`GET`, `HEAD`, `OPTIONS /auth/google/callback`) continuam `not_verified`. No comparador estrutural da composição pós-integração há 46 diferenças de rota/método, 6 diferenças de policy (os métodos de duas rotas Superadmin), 17 diferenças de módulo/dependência, 1 de configuração segura e 1 de navegação. O total não deve ser interpretado isoladamente: duas rotas GET foram demonstradas por conteúdo e quatro métodos permanecem sem essa prova. A comparação completa continua `equal=false`.

Na primeira execução Prism, a raiz da worktree Prism duplicada em `PYTHONPATH` fez o loader seguro rejeitar duas origens para `activity_plugin`; isso retirou `/dashboard/activity` e alterou artificialmente cinco observações de navegação. A causa foi corrigida no harness e confirmada pela proveniência dos módulos. Com `PYTHONPATH` sem a raiz Prism, os resultados reproduzidos são 75/3 acima; nenhum guard de origem foi enfraquecido.

## Testes

| Execução | Resultado |
|---|---|
| Suite G47 de referência | 701 executados; 684 aprovados; 17 ignorados; 0 falhas/erros. |
| Suite central final `dev/test.ps1` | 750 executados; 733 aprovados; 17 ignorados; 0 falhas/erros. |
| Testes focados G48 parity com opt-in sintético | 9 aprovados; zero falhas. |
| Testes de composição/monitoring/session/OAuth executados antes do fecho | 40 aprovados; zero falhas após correção do contrato de conteúdo do incidente. |
| Comparador HTTP | 102 observações; 2 conteúdos de leitura resolvidos, 18 recusas esperadas e nenhuma aceitação de CSRF inválido. |
| `git diff --check` | aprovado nos deltas integrados e no fecho. |

Os 17 ignorados são 10 testes Linux Filer (`Linux Engine required`) e 7 testes Email legacy desativados por falta de reconciliação. Não são aprovados. O runner G9.3 bloqueia rede, processos externos e SQLite fora da raiz sintética; a captura opt-in usou fixtures artificiais e provider falso.

## Segurança e limites

- O plugin de monitoring não é montado por omissão. Ativá-lo exige configuração explícita de laboratório e provider sintético completo; POST de alertas e destinatários continuam ausentes.
- A policy global de monitoring é Superadmin-only e verificada antes da leitura do provider.
- A presença de credenciais não ativa operações; esta missão não tocou em configuração de serviços.
- OAuth SQLite continua apenas laboratório/injeção. Callback legacy, OAuth Google, revogação operacional, credenciais e serviços externos não foram alterados nem testados.
- Nenhuma migrations real, CT, base, sessão operacional ou serviço externo foi acedido.
- Continuam as duas revisões quick-actions/CSRF, 16 lacunas da matriz G47 e as 3 linhas de callback não verificadas. A matriz não prova paridade de cada módulo/handler.
- C7.1-F2 não foi reavaliado nesta missão; não se declara confirmado.
- Os 10 testes Linux Filer e 7 Email legacy continuam pendentes.

## Estado de integração

Branch: `integration/g48-convergencia`. O commit funcional mais recente antes da documentação final é `f37f6c71ccd98f09bccaccac49821173e9b6e908`; a coordenação, manifesto e este relatório ficam registados no commit documental seguinte. A candidata é exclusivamente de desenvolvimento/laboratório: sem push, publicação ou autorização de ativação operacional.
