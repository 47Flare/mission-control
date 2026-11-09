# Progresso da migração — G57 e histórico G49+

## G57 — factory de ligação das preferências

- Base G56 congelada: `642c2649ff36954d08b04645a34697b77b66c29c`.
- O caminho default da composição deixou de importar/chamar diretamente `clients.connect`; uma factory Core abre o `CLIENTS_DB` configurado e preserva `sqlite3.Row`, FK, timeout e transações.
- A persistência continua no mesmo ficheiro e schema legacy; não foi criada independência física, migration ou tabela.
- A adaptação do URI `mode=rw` para caminho absoluto mantém uma verificação prévia `is_file()` por compatibilidade com o audit hook G9.3. Existe uma janela teórica de corrida entre a verificação e a abertura.
- Suite após adaptação: 887 executados, 870 aprovados, 17 ignorados, zero falhas/erros. Ignorados: 10 Linux Engine/Filer e 7 Email legacy.
- A auditoria Seth G57 e o commit final aguardam o fecho do manifesto/relatório.

## G55 — preferências do Dashboard através de port host-owned

- Base congelada G54: `a71ee1a60f530024e327a3c15df6adce53bd3033`.
- Nexus definiu `DashboardPreferencesPort`; o Core host injecta o adapter transitório e a shell usa apenas o port. Os pins são lidos em cada pedido, restringidos às ferramentas visíveis e só podem ser alterados após CSRF e autorização de rota.
- Identidade, membership e contexto delegado são revalidados na operação. Sem conta seleccionada, a leitura não mostra pins e as escritas são recusadas; revogação mantém os dados guardados mas retira a visibilidade.
- Suite final: 861 executados, 844 aprovados, 17 ignorados, zero falhas/erros. Os ignorados (10 Linux Engine/Filer, 7 Email legacy) não contam como aprovados.
- O storage ainda delega em `core.dashboard_preferences`/`clients.py`; a independência física fica para uma fatia posterior. CSRF inválido continua 403 no legacy e 400 no Core; ambos recusam.
- Seth concluiu auditoria G54 com GO condicionado sintético e apontou um hash stale no manifesto G54. G54 não foi alterada; G55 volta a calcular hashes/blob dos ficheiros integrados.
- Próximo: congelar G55, pedir auditoria Seth read-only e iniciar uma geração seguinte em worktree distinta, sem alterar este checkpoint.

## G54 — porta de leitura para landing do Dashboard

- G53 congelada em `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`; integração funcional G54 `0f184dfb848a8da2c9851eadd9ce6517aa6156b9`, candidata documental congelada `a71ee1a60f530024e327a3c15df6adce53bd3033`.
- A shell recebe `DashboardReadModel`; o adapter verifica identidade e reavalia contexto/permissões, mas continua a delegar em `clients.py`, `support.py` e `tool_catalog.py`. `dashboard_preferences.py` continuava ligado directamente a `clients.py` e foi o âmbito G55.
- Suite: 840 executados, 823 aprovados, 17 ignorados, zero falhas/erros. Ignorados Linux Engine/Filer e Email legacy mantiveram-se pendentes.
- Seth auditou o SHA congelado read-only: GO condicionado para desenvolvimento sintético; NO-GO operacional, paridade total, substituição e publicação. Encontrou um P2 de divergência do hash de `ACTIVE_MISSIONS.md` no manifesto; G54 foi preservada sem alterações.

## G53 — landing cliente na composição Core-only

- Base G52 congelada: `ae6043d7d64a4b2db6088fd42251f64acf50bf3c`, sem alterações posteriores.
- Lacuna fechada no modo sintético: a factory Core-only pode instalar explicitamente o shell e a landing `/dashboard/client/`, reutilizando `clients.py` e o template modular existente. O portal legacy permanece default e isolado.
- Entregas Nexus, Prism e Aegis integradas selectivamente; suite central: 827 executados, 810 aprovados, 17 ignorados, zero falhas/erros. Os ignorados (10 Linux Engine/Filer e 7 Email legacy) continuam pendentes.
- Commit funcional da candidata: `5d00714aee6b2b0cadbd46cb4175006daae538db`; os documentos de integração fixam proveniência e resultados antes da auditoria Seth.
- G53 não declara OAuth operacional, módulos independentes adicionais ou paridade total. Próximo passo: auditoria Seth read-only da candidata congelada; iniciar G54 em worktree separada durante a auditoria.

## G52 — jornadas autenticadas de laboratório integradas

- Base G51 congelada e preservada: `817402c89d7f33c8f9c6f05ba83d272259642e6`; G52 `integration/g52-continuum` foi criada nesse SHA.
- Nexus montou account selection através de `core.auth_routes` numa variante Core-only lab opt-in; o bootstrap legacy continua no default e o commit intermédio com handlers duplicados não foi integrado. Aegis provou callback válido/replay apenas no OAuth lab. Prism comparou observações HTTP com flow sintético comum no callback válido e fake legacy nos casos inválidos.
- Suite central G9.3: 820 executados, 803 aprovados, 17 ignorados, zero falhas/erros. Os ignorados (10 Linux Filer + 7 Email legacy) continuam pendentes. `git diff --check` G51→G52 passou.
- Seth auditou G51 read-only: 10/10 artefactos válidos, GO condicionado sintético e NO-GO OAuth operacional/paridade/substituição/publicação. Depois, auditou G52 read-only: SHA e worktree exactos, 11/11 artefactos verificados, GO condicionado sintético e NO-GO OAuth operacional/paridade/substituição/publicação; não repetiu a suite.
- Não inferir segurança OAuth operacional nem paridade total. Sem Google, serviços/CTs, credenciais/dados reais, migrations operacionais, workers, push ou publicação.

## G51 — evidência HTTP sintética de autenticação

- Candidata `integration/g51-continuum`, baseada no SHA congelado G50 `4ef013bd65a9d59baf96711f03ad020fab8db18a`; G50 permanece preservada.
- Integradas selectivamente as entregas Prism (`aa2719237d24be815019f252a28769ba97b6d6ba`), Aegis (`c0954c9154932c664a8e920c35adcf9eba7e0261`) e Nexus (`dcdcda816f3f566af9d036a393d00ab39d7be75a`). Só testes e documentação foram acrescentados; aplicação e configuração operacional não mudaram.
- `dev/test.ps1`: 814 executados, 797 aprovados, 17 ignorados, 0 falhas/erros. Ignorados: 10 testes Linux Filer e 7 testes Email legacy; continuam pendentes.
- Cobertura nova verifica selecção de conta Core por HTTP, observações de auth via Flask test clients e isolamento/replay de OAuth state apenas no bootstrap sintético. Não demonstra callback Google válido, wiring automático da port na composição, membership operacional, paridade completa ou prontidão de publicação.
- Próximos passos: congelar commit final e manifesto verificável; auditoria Seth read-only do SHA exacto; iniciar G52 noutro worktree sem alterar G51.

## Identidade do checkpoint

- Base congelada: `integration/g48-convergencia` @ `3ef09db72bc3d8255c83a051ff1b9d51a9bed243`.
- Integração G49: `integration/g49-continuum`.
- Estado: desenvolvimento inicial; ainda não é uma candidata auditável nem conclusão da Operação Libertação Total.
- G48 permanece sem alterações para auditoria Seth independente.

## Auditoria independente G48 recebida

Seth auditou em read-only exatamente o SHA G48. Confirmou worktree limpa, 30/30 entradas do manifesto com blob/hash coincidentes e repetiu a suite: 750 executados, 733 aprovados, 17 ignorados, zero falhas/erros. Parecer: GO condicionado para desenvolvimento sintético; NO-GO para paridade integral/substituição e para considerar OAuth operacional corrigido.

Findings: (P1) callback operacional continua com `SessionOAuthStateStore` sem consumo atómico entre pedidos concorrentes; (P1) paridade funcional não demonstrada, incluindo login/mutações ausentes e conteúdo não verificado; (P2) 17 testes continuam ignorados. O Seth não encontrou bypass adicional na policy/CSRF de monitoring ou no quick action revisto. Esta auditoria cobre apenas G48; G49 não está auditada.

## Estado confirmado no início

| Frente | Situação observada | Próxima prova |
|---|---|---|
| Core e Plugin Manager | Core API 1.1.0; loader/distribution e guards no tree. | Auditoria adversarial independente Seth; lifecycle e absent/disabled nas duas composições. |
| Composição Dashboard | `core/dashboard.py` usa Plugin Manager, mas `include_legacy_dashboard` chama `mount_legacy_dashboard`; `legacy_dashboard_composition.py` adapta blueprints existentes. | Inventário Nexus e medir handlers ainda importados, inicializadores e dependências. |
| Autenticação/sessões | `auth.py` permanece dono das rotas OAuth/login/logout; callback final constrói fluxo com `SessionOAuthStateStore`. | Revisão Forge/Aegis; consumo server-side atómico ainda não ligado ao callback operacional. Não contactar Google. |
| Domínios/monitorização | G48 resolve dois GET apenas para Superadmin, com provider sintético/read-only opt-in. | Validar conteúdo/isolamento e distinguir dessas rotas as mutações ainda ausentes. |
| Paridade | Matriz G48: `equal=false`; 16 lacunas funcionais, 2 revisões quick-actions/CSRF e 3 métodos callback não verificados. | Reproduzir com comparador e evidência HTTP/content; Prism. |
| Testes | G48 reporta 750 executados, 733 aprovados, 17 ignorados, zero falhas. | Reexecutar em G49 e manter 10 Linux Filer + 7 Email legacy separados se ainda ignorados. |
| Operações de plugins | G48 mantém integrações protegidas/desligadas conforme relatório. | Confirmar em código/testes sem contactar qualquer serviço real. |

## Inventários independentes G49

- **Prism:** confirmou que o comparador estrutural não mede o comportamento; a captura HTTP não cobre login nem callbacks operacionais; o marcador comum de domínio não prova conteúdo de incidente específico; duplicados na chave podem ser descartados por sobrescrita. Estes achados estão a ser corrigidos no comparator e testes novos, sem mexer nas fixtures G48.
- **Nexus:** confirmou que as 12 interfaces administrativas e o portal do cliente usam adapters da composição legacy; Core foundations e backfills têm lifecycle separado; `clients.py` permanece autoridade de identidade/permissões; resources/domains ainda importam handlers legacy; existem duas famílias SQL em paralelo. Está a extrair apenas o catálogo declarativo, preservando a fachada e os handlers.
- **Forge:** confirmou P1 OAuth concorrente e P2 vários inícios OAuth por sessão sobrepostos. A identidade de cliente revalida contra `clients.py`; sessão admin continua distinta. Está a desenhar uma factory/contrato de login Core sem alterar `auth.py` ou configuração do host.
- **Aegis:** está a implementar store server-side de state com consumo atómico e binding de sessão, explicitamente sem wiring operacional.

As worktrees de implementação especializadas partem do mesmo SHA G48 e têm ownership separado. Prism: comparator/evidência; Nexus: catálogo da composição; Aegis: novo módulo de store OAuth e testes próprios; Forge: boundary Core para rotas/wiring OAuth, condicionado a uma fatia testável. Vega fica sem tarefa até surgir trabalho de interface sem sobreposição; não foi criada atividade artificial.

## Inventário e coordenação

Inventário de composição e classificação: `LEGACY_DECOMPOSITION.md`. Arquitetura alvo e invariantes: `MODULAR_TARGET.md`. A auditoria G48 e os inventários de identidade, paridade e extração estão delegados a Seth, Forge, Prism e Nexus em threads nativas; a base comum das worktrees especializadas é o SHA G48.

## Próximos marcos

1. Receber e rever os quatro relatórios read-only.
2. Escolher um read path de valor funcional e baixo risco com base no código e na matriz; não abrir mutações por conveniência.
3. Formalizar ownership por ficheiro, contrato, testes sintéticos e critérios de interrupção antes de escrita especializada.
4. Integrar seletivamente e executar regressões G48; manter lista explícita de ignorados e limitações.
5. Congelar candidato G49, produzir manifesto/relatório e solicitar auditoria independente Seth.
6. Enquanto Seth audita, iniciar a geração seguinte a partir do SHA congelado noutra branch/worktree.

## Limites

Sem push, publicação, deploy, CTs, Proxmox, rede/infraestrutura, Google real, Stalwart, MariaDB, credenciais, dados de clientes ou migrations operacionais. Hashes e relatórios locais não demonstram paridade operacional.

## G49 consolidada — estado pós-integração

As entregas Forge, Vega, Aegis, Nexus e Prism foram revistas e integradas seletivamente na branch integration/g49-continuum. O commit funcional do Inter é 72560eac2a548d3ae6f34f607d08dbad9e8bb65d; o relatório e manifesto final registam os commits de origem, deltas e hashes.

A integração inclui: catálogo legacy extraído sem remover handlers; comparador de paridade mais estrito; store OAuth SQLite host-injetada, sem ligação operacional; factory Core de login/OAuth montada apenas mediante injeção explícita; template modular e testes de conformidade. O template usa endpoints Core namespaced. Rotas de cliente dependem de port explícita e são incompatíveis com o portal legacy na mesma composição.

Validação G9.3 final: 788 executados, 771 aprovados, 17 ignorados, 0 falhas/erros, em Windows com Python 3.12.14 e dependências offline. Os 10 testes Linux Filer e 7 testes legacy Email permanecem pendentes. Não houve ligação a Google, serviços, CTs, dados reais ou migrations operacionais.

Próximo marco: fixar o SHA final documental, solicitar auditoria Seth read-only desse SHA e iniciar G50 em branch/worktree separada. A store atómica ainda precisa de wiring seguro no callback operacional; não declarar paridade total, modularização completa ou prontidão de publicação.

## G50 — checkpoint de arranque

G50 parte exatamente da candidata G49 02a30ebe63f267c4b0e40c5dbcfd2000d489cafe numa nova branch/worktree. A G49 permanece preservada e foi entregue a Seth para auditoria independente read-only.

Frentes paralelas atribuídas: preservação de sessão nas rotas Core (Forge); store OAuth apenas no bootstrap sintético lab (Aegis); adapter Core de seleção de conta sobre clients.py (Nexus); encaminhamento guest para login modular (Vega); paridade auth por HTTP com evidência separada (Prism). Ownership e caminhos estão registados em G50-I-REPORT.md.

A geração está no checkpoint inicial, sem alterações funcionais integradas. A suite G49 herdada passou 788/771/17/0 em Windows; G50 voltará a executar os testes consolidados depois da integração. Continuam sem prova os 10 testes Linux Filer e 7 Email legacy; nenhum é contado como aprovado.

Não modificar G48/G49, serviços reais, CTs, dados, rede ou configurações operacionais. Sem push ou publicação.

## G50 consolidada — autenticação sintética e port de conta

- Base funcional: G49 `02a30ebe63f267c4b0e40c5dbcfd2000d489cafe`; branch G50 `integration/g50-continuum`.
- Forge preserva sessões autenticadas quando falha o início/callback OAuth da factory Core, removendo apenas o contexto OAuth pendente. `auth.py` e a integração Google operacional não foram alterados.
- Aegis liga `SQLiteOAuthStateStore`/binding de sessão exclusivamente ao bootstrap `enable_synthetic_auth=True`; schema SQLite preparado sob o root laboratorial. O callback operacional continua sem esta store.
- Nexus disponibiliza `LegacyAccountSelection` que delega em `clients.py` e revalida membership/conta/delegação; falta injecção explícita na composição Dashboard e prova HTTP completa.
- Vega redirecciona anónimos para login Core só se a rota está montada; sem rota preserva 401. Prism acrescenta comparação sanitizada por percurso, mas as fixtures não executam handlers nem demonstram state/session real.
- Validação final local: 802 executados, 785 aprovados, 17 ignorados, 0 falhas/erros; `git diff --check` passou. Os 10 testes Linux Filer e 7 Email legacy continuam pendentes.
- Seth verificou a candidata G49 anterior em read-only: manifesto 29/29 blobs/hashes válidos após usar `artifacts`; GO condicionado para desenvolvimento sintético, NO-GO operacional/paridade. G50 aguarda auditoria independente do SHA congelado.
- Próximo foco: integrar o account-selection adapter apenas por opção explícita de host e provar rota, CSRF, sessão, revogação e conteúdo via clientes Flask sintéticos; reforçar evidência de paridade baseada em HTTP real sem mexer nas policies para nivelar métricas.

## G51 em curso — auth por HTTP sintético

- Base funcional: G50 `4ef013bd65a9d59baf96711f03ad020fab8db18a`; branch `integration/g51-continuum`.
- Nexus testa o contrato AccountSelectionPort através das rotas Flask Core com sessões e autoridade `clients.py` sintéticas.
- Prism converte evidência de auth declarada em observações de test clients, mantendo as lacunas e diferenças reais explícitas.
- Aegis testa binding entre sessões, fluxos OAuth simultâneos e replay no bootstrap sintético, sem alterar runtime.
- Seth auditou o SHA G50 exacto: manifesto 22/22 artefactos válidos, GO condicionado para desenvolvimento sintético; OAuth operacional e paridade/substituição permanecem NO-GO. A suite iniciada pelo auditor não teve resultado completo confirmado; a execução G50 central passou 802/785/17/0.
- Sem OAuth operacional, Google, serviços/CTs, dados reais, credenciais, migrations operacionais, push ou publicação.

## G56 — fronteira de armazenamento de preferências

G56 introduz o contrato `DashboardPreferencesStore` e move as queries das tabelas de pins para `SQLiteDashboardPreferencesStore`, construído com uma connection factory. A composição aceita um store alternativo e o adapter deriva o âmbito a partir da identidade/contexto Core atual. A implementação não cria nem migra tabelas.

A composition root default ainda fornece `clients.connect`, pelo que o ownership SQL ficou separado, mas a persistência física legacy não foi removida. Os testes sintéticos confirmam concorrência, rollback, escopo, revogação, CSRF e armazenamento injetado independente. A suite final passou 877/860/17/0. Ver [relatório G56](../core/G56-I-REPORT.md) e [manifesto](../core/G56-integration-manifest.json).
