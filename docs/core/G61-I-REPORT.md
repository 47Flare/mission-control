# G61-I — Relatório de integração

## Candidata

- Branch: `integration/g61-plugin-command-center`
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g61-inter`
- Base G60 documental: `fdd3b6bf5c908ce5c2ac8c335b9c3876656788d2`
- Base funcional G60: `93f951d396bff37535888b265046662c8c142314`
- Core API: `1.1.0`
- Estado: candidata de laboratório; sem push, publicação, CTs ou serviços reais.

## Entrega funcional

`/dashboard/admin/plugins` é uma interface PT/EN integrada no Core. Mostra catálogo host-owned, instalação e versão conhecidas, compatibilidade, dependências e estados atual, pretendido e aplicado; permite pedidos de ativação/desativação e consulta de histórico. O backend exige identidade autenticada `superadmin`, decisão positiva Core `admin:plugins` e, em POST, CSRF válido. IDs, versão e dependências são obtidos da composição confiável; o pedido HTTP não instala nem executa código.

O estado durável usa `SQLitePluginStateStore`, fornecido e inicializado explicitamente pelo host numa raiz laboratorial dedicada (`FLAREBO_LAB=1`, `FLAREBO_PLUGIN_STATE_ROOT` absoluto e ficheiro `plugin-state.sqlite`). A tabela não é criada automaticamente e a base de clientes/serviços não é usada. Cada alteração usa revisão compare-and-set, chave de idempotência e transação; o histórico guarda versão, ação, estados, resultado e ator pseudonimizado por HMAC. Erros persistidos e expostos são sanitizados.

O POST altera apenas o estado **pretendido**. A composição em execução não é alterada. Uma aplicação Core nova lê o snapshot, aplica os plugins através do Plugin Manager e só confirma o estado **aplicado** após composição bem-sucedida e CAS. CAS obsoleto invalida a composição: a fábrica falha e não devolve a app stale. Isto não é hot-unload nem reinício remoto de serviço.

## Prova HTTP Hosting

Executada em venv descartável com a wheel G60 `47flare_hosting_plugin-1.0.0-py3-none-any.whl`, SHA-256 `cc398a34cfd9cd8078ab90f1bdeac0572ba5fcdfff142fdd01aca76120cfde71`, instalada sem rede e sem dependências adicionais. Dados e identidades foram sintéticos.

1. Composição inicial: Hosting ativo; rotas de lista e detalhe respondem com dados sintéticos; Core health responde 200.
2. Cliente sem privilégio recebe 403; CSRF inválido recebe 400 e não altera revisão.
3. Superadmin pede desativação por POST. O resultado é pendente; a composição antiga continua ativa e o estado aplicado ainda é `enabled`.
4. Nova composição: estado aplicado `disabled`; não existe instância/menu Hosting nem rota de Hosting (404); Core health continua 200.
5. Superadmin pede reativação pela página Core ainda disponível; a resposta é pendente.
6. Terceira composição: Hosting volta a ativo, menu e rotas regressam, lista/detalhe respondem e Core health continua 200. Histórico contém as duas operações.

O harness executado foi `dev/g61_hosting_command_center_journey.py`; ficou fora da descoberta da suite consolidada porque exige a wheel instalada, evitando misturar package instalado com os testes source-tree no mesmo processo.

## Segurança e auditoria técnica

- Store e rotas administrativas recusados fora do host laboratorial explicitamente opt-in; o caminho SQLite tem de ser diretamente filho da raiz laboratorial e chamar-se `plugin-state.sqlite`.
- Nenhuma instalação, atualização, remoção, `pip`, reload de processos ou configuração operacional é feita pela interface.
- Dependências são validadas antes de persistir; não há ativação automática de dependências.
- As composições usam catálogo, loader verificado, identidade de versão e Plugin Manager já existentes.
- Revisão Aegis read-only: findings de CAS obsoleto, defaults de dependências, estado aplicado e estados não terminais foram tratados nos commits Nexus/Forge e cobertos por testes de composição/estado.
- Auditoria Seth read-only ao candidato congelado `672dbbc8f00a280cb44bf141940b6645336b8249`: **GO condicionado para laboratório; NO-GO operacional**. Não alterou a worktree. Identificou dois P2: a UI bloqueava desativação quando o plugin estava problemático, e o histórico filtrava plugin depois de um limite global de 500.
- Ambos os P2 foram corrigidos em commits posteriores ao SHA auditado: a UI permite pedir desativação mesmo com estado pendente/problemático, enquanto continua a bloquear ativação insegura; o filtro de histórico é aplicado por plugin antes do limite. O Seth confirmou read-only o follow-up no SHA `4da04dbf3b44bf8c3786e986745a6351337b89bb`: os dois fixes estão corretos e os 22 testes dirigidos passam. A regra da UI é coberta por asserção do código JavaScript, sem teste DOM do botão. O SHA `672dbbc8` auditado inicialmente permanece imutável.

## Testes

- `dev/test.ps1` antes das correções do Seth: **932 executados; 915 aprovados; 0 falhas/erros; 17 ignorados**.
- Suite dirigida de estado, composição e HTTP após correções: **22 passaram**.
- Suite integral no HEAD `4da04db`: **935 executados; 918 aprovados; 0 falhas/erros; 17 ignorados**. Os 17 requerem Linux Engine e continuam pendentes neste Windows.
- Harness da wheel Hosting: **1 jornada passou** numa venv separada com instalação offline; `pip check` sem dependências quebradas.
- `git diff --check`, `py_compile` dos ficheiros Python alterados e `node --check static/admin_plugins.js`: validações finais registadas no manifesto.

Uma execução inicial da suite teve quatro erros porque o fixture Prism guardava SQLite em `devdata`, fora da raiz temporária permitida pelo runner G9.3. Os fixtures passaram a usar a `TEMP` isolada fornecida pelo runner; a repetição integral no HEAD `4da04db` terminou sem erros.

## Estado e limites

Filer, Maily, SQL-Eler, Ticker e Hosting continuam sujeitos aos seus contratos e travas anteriores. O estado aplicado nesta missão é apenas de composições sintéticas. Não prova paridade com a publicação, funcionamento operacional ou autorização para ativar serviços externos. O Core não oferece instalação de plugins pelo Dashboard e o operador/host continua responsável por criar uma composição nova. Os 17 testes que exigem Linux continuam não executados.
