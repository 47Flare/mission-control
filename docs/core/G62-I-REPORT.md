# G62-I — Relatório de integração

## Estado da candidata

- Branch: integration/g62-plugin-lifecycle
- Worktree: C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g62-inter
- Base G61: 267eb5991906bd2eb63f11a8e0e8428f10dec79c
- Core API: 1.1.0
- Estado: candidata laboratorial; não publicar nem ativar em serviços reais.
- Auditoria independente read-only: concluída no SHA a2758811d088bd0720a70370c5218e30d22c0eae; parecer GO laboratorial condicionado, sem finding crítico/alto confirmado. A auditoria não executou testes.

## Resumo

A G62 acrescenta um journal tipado, uma API administrativa Superadmin/CSRF e um worker offline separado do processo web. Os artefactos têm de constar de catálogo local aprovado, corresponder a hashes, manifesto e RECORD válidos e satisfazer o lock G9.3. O worker instala versões em slots próprios e deixa o pedido em composing; só uma composição Core nova pode confirmar o estado aplicado. A jornada sintética demonstrou instalação v1.0.0, atualização v1.1.0, rollback para v1.0.0 e remoção lógica, mantendo Core health 200 em cada composição. Um programador independente construiu e instalou o plugin demo usando apenas materiais públicos do SDK. Isto não demonstra prontidão operacional: o plugin corre no processo Core, a venv não é sandbox, não há autenticação de publicador e a remoção física/GC de slots não está implementada.

## Agentes e commits

| Responsabilidade | Branch de origem | Commit |
| --- | --- | --- |
| Forge — contrato e journal | feature/g62-forge | 80ae72d15470a1bc24335b188e097c752612e488 |
| Aegis — âmbito de leitura Hosting e revogação | feature/g62-aegis | 8d8a677eaa0753ea7bf5e8a48383f639cf07f51b |
| Vega — UI administrativa PT/EN | feature/g62-vega | 71aee7150f724c6980eeabeb4942bb54e607a314 |
| Prism — plugin SDK independente | feature/g62-sdk-independent | 811f019b58b1924e44bf3d788dfc5a0560f15fd2 |
| Nexus — worker e executor offline | feature/g62-nexus | 96685790ea4035d0e1f014d538f9959b06242ca6 |

As entregas especializadas foram integradas por branches locais; não houve push. A alteração de fixture Hosting fornece o ClientContext agora requerido pelo contrato de leitura G62.

## Arquitetura e fluxo demonstrado

1. O Core expõe /dashboard/admin/plugin-lifecycle/status, /operations e POST /plugins/<plugin_id>/operations, apenas com FLAREBO_LAB=1, journal dedicado e catálogo host-owned.
2. Cada POST exige Superadmin, autorização Core admin:plugins, CSRF, revisão compare-and-set, chave de idempotência e um ID de artefacto aprovado. O corpo não aceita paths, comandos ou argumentos de processo.
3. O processo web apenas enfileira intenção. Um comando local fixo inicia python -m core.plugin_artifact_worker; o worker não importa o plugin nem aceita argumentos vindos de HTTP.
4. O worker valida catálogo, dependências, wheel, RECORD, manifestos e hashes; instala numa venv nova por versão com --no-index --require-hashes, valida o slot e promove o apontador de seleção atomicamente.
5. O estado fica composing. Um host compõe uma aplicação Core nova e verifica health, rota, versão e CSRF. Depois, a confirmação host-only compara revisão e hash da seleção antes de persistir applied.json e marcar succeeded.
6. Falhas de composição podem restaurar a seleção anterior por CAS. Isso é rollback de código/configuração de seleção, não rollback de dados.

### Jornada HTTP e composição

Área descartável: C:\Users\Montas\Documents\47flare\release-lab\g62-plugin-lifecycle-20261109\executor-lab-final.

Python 3.12.14; 17 wheels do lock G9.3; instalação sem índice externo. A API foi chamada pelo Flask test_client com identidade Superadmin sintética e token CSRF. O worker foi iniciado num processo separado. Para cada passo, uma nova instância de Python/Core compôs o slot selecionado:

| Ação | Versão observada na nova composição | Core health | Rota demo | Resultado |
| --- | --- | ---: | ---: | --- |
| Instalar | 1.0.0 | 200 | 200 | confirmado |
| Atualizar | 1.1.0 | 200 | 200 | confirmado |
| Rollback | 1.0.0 | 200 | 200 | confirmado |
| Remover da seleção | ausente | 200 | 404 | confirmado |

As composições com plugin também verificaram POST sem CSRF = 400 e POST com token sintético = 200. Após remover, selection.json e applied.json não incluem o plugin. Os dois slots e wheels permanecem no laboratório para preservar histórico e permitir rollback. A remoção demonstrada é lógica, não eliminação física.

O worker não está isolado por identidade/permissões de sistema operativo, e a venv não constitui sandbox. O worker usa instalação pip sem índice e configuração host-owned; isso não equivale a isolamento de rede ao nível do sistema operativo.

## Prova do SDK independente

O autor independente consultou apenas docs/core/PLUGIN_SDK_V1.md, o README e exemplo público, builder e harnesses públicos; não consultou Core, auth.py, testes internos ou relatórios. Entregou distribuição, manifesto, factory, entry point, permissões, rota, catálogo e testes. A dependência foi fixada a Flask==2.2.5 para caber no lock. Builds repetidos em Python 3.12.14 produziram:

- 47flare_independent_demo-1.0.0-py3-none-any.whl: SHA-256 a4f13619f3cfb0b7cae633654450e8a699c64030096f153fd49e344b6d2c8ff9.
- 47flare_independent_demo-1.1.0-py3-none-any.whl: SHA-256 b0037b39a090efcaf5b09072511c4532a8fb21bbabec30541f18a2d66680cdb7.

Os dois builds de cada versão repetiram o hash. A v1 instalada/desativada não cria rota nem importa código; ativada responde HTTP sintético e exige autorização/CSRF. Os testes instalados passaram (3/3); depois de pip uninstall na venv descartável, Core health continuou 200, a rota respondeu 404 e o teste de ausência física passou (1/1). pip check passou antes e depois. O SDK continua a exigir configuração host-owned; não existe instalador genérico operacional.

## Hosting e isolamento

Aegis ajustou o port para receber âmbito de leitura imutável derivado pelo Core e revalidar identidade, autorização e associação depois da chamada ao provider. Os testes focados reportaram 14 testes de plugin e uma jornada sintética aprovados. A suite consolidada também passou. A revogação impede novas leituras e impede devolver o resultado quando detetada antes da resposta; não é possível retirar bytes depois de a resposta HTTP ter começado. O provider continua a ser código host confiável.

## Locks e proveniência local

- Lock Windows CPython 3.12: SHA-256 fc08a06181e872e0297c544e93843ff6dba40296f2db57989f84a88841b94b23.
- Manifesto da wheelhouse: SHA-256 9c5f1b7726efcdddfea71cc700c2d4b00f795c1e1c42e93dd441a05cd2074f00, 17 wheels.
- A wheelhouse foi verificada por hash e RECORD; não continha .pth nem .pyc.
- A API valida configuração e caminhos dentro da raiz laboratorial; o journal é criado explicitamente pelo host.
- Hashes e RECORD comprovam consistência local com a aprovação host-owned. Não autenticam o publicador nem substituem uma assinatura/cadeia externa de confiança.

## Testes e verificações

| Verificação | Resultado |
| --- | --- |
| Suite dev/test.ps1, Python 3.12.14 | 976 executados: 959 aprovados, 17 ignorados, 0 falhas |
| Testes de artefactos/executor, após adaptação do lock | 12 aprovados |
| API de lifecycle | 7 aprovados |
| Catálogo real de cinco plugins | 14 aprovados |
| Jornada lifecycle HTTP + worker + composição fresca | instalar, atualizar, rollback e remoção lógica aprovados |
| Prova isolada de instalador offline com wheel sintética | PASS; plugin_code_imported=false, slot pronto |
| SDK instalado/ativado/desativado | 3 aprovados |
| SDK após remoção física na venv descartável | 1 aprovado; pip check limpo |
| node --check static/admin_plugins.js | PASS |
| py_compile dos componentes G62 | PASS |
| git diff --check | PASS |

Os 17 ignorados continuam pendentes: dez testes que requerem Linux Engine e sete testes de operações antigas de email desativadas. Não foram contados como aprovados. Não foi feita validação Linux, instalação operacional, teste contra Stalwart/MariaDB, nem integração com serviços reais.

Durante a integração foram corrigidos três problemas de preparação: o parser inicial do worker não aceitava o formato G9.3 ==versão --hash=sha256:…; a factory Nexus não importava PluginArtifactExecutor; e a fixture de composição de cinco plugins não fornecia ClientContext requerido pelo Hosting. A instalação do lock usa agora --require-hashes; a suite completa foi repetida depois das correções e passou.

## Estado das operações e bloqueios

- Demonstrado em laboratório: pedido autorizado, CSRF, journal persistente, instalação offline aprovada, update, rollback, composição nova, confirmação do aplicado e retirada lógica.
- Não demonstrado/operacional: produção, execução com privilégios reduzidos, sandbox, autenticação do publicador, gestão concorrente multi-host, continuidade de serviço, instalação em CTs, Linux, rollback de dados e eliminação física segura dos slots.
- Remoção física: a prova SDK demonstra pip uninstall numa venv descartável. O executor G62 não apaga slots/wheels; a remoção pelo executor é lógica para evitar apagar código ou dados ainda referenciados.
- Auditoria independente read-only (SHA a2758811d088bd0720a70370c5218e30d22c0eae): GO laboratorial condicionado; nenhum defeito confirmado crítico/alto que impeça este âmbito. O auditor confirmou branch/HEAD/worktree limpa, reviu API, journal, worker, executor, loader, UI e manifestos; não executou testes nem alterou o estado.

## Parecer Inter

GO laboratorial condicionado para a jornada sintética de ciclo de vida e prova pública do SDK. NO-GO operacional. A G62 entrega uma candidata verificável em ambiente descartável, não uma plataforma de instalação segura para serviços reais. A interface não lança pip; a composição e confirmação têm de ser orquestradas por um host local de confiança.
