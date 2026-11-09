
# G49 — Integração contínua e checkpoint consolidado

## Estado

- Branch: integration/g49-continuum.
- Worktree: C:/Users/Montas/Documents/47flare/worktrees/integration-bo-g49-inter.
- Base preservada: integration/g48-convergencia em 3ef09db72bc3d8255c83a051ff1b9d51a9bed243.
- Commit funcional central: 72560eac2a548d3ae6f34f607d08dbad9e8bb65d.
- Estado: entregas G49 revistas e integradas seletivamente; testes sintéticos aprovados; pronta para auditoria independente read-only do SHA final após registo documental.
- A G49 não demonstra paridade total, OAuth operacional seguro nem prontidão de publicação.

O relatório inicial do checkpoint G49 foi substituído por este estado consolidado. O inventário arquitetural e os documentos de migração continuam a descrever as fronteiras legacy/modulares.

## Entregas especializadas verificadas

| Responsável | Branch | Commit de origem | Integração | Resultado |
|---|---|---|---|---|
| Forge | feature/g49-core-identity | 326a576c024b4d6704a8a2a233cd2af1aed77e93 | commits seletivos 1c1bd14, 73c32d2, cd102ac, 0b7c5e1 | Factory de rotas Core e testes; não alterou auth.py nem clients.py. |
| Vega | feature/g49-dashboard-functions | 184e70ef0eb3a0aa3d41d208719c103e1cb6feb9 | 4895c7f, b6973bb | Template de login modular PT/EN, acessível e com target escapado. |
| Aegis | feature/g49-oauth-state | 6c27faca83917e7c69b9c544fd14e63a6cded424 | 42295ac, eec2743 | Store SQLite server-side com consumo atómico, expiração e binding por sessão; não ligada ao bootstrap. |
| Nexus | feature/g49-module-extraction | b8366ad9eb8136ab83d556b745f6399a58ab028b | c822c00 | Catálogo declarativo extraído; fachada e handlers mantidos. O relatório central do Inter foi preservado. |
| Prism | feature/g49-http-parity | 2f9968bcc119bcee266f44f543196406b28448f6 | fbc10a0, 3f5c2f1 | Evidência duplicada rejeitada; conteúdo específico separado de mera presença estrutural. |

As cinco worktrees de origem foram verificadas limpas depois das entregas. G48 permaneceu inalterada.

## Integração funcional do Inter

- core/dashboard.py aceita um CoreOAuthFlow explícito e monta a factory Core apenas quando o host o injeta.
- O mesmo objeto de identidade, lifecycle de sessão e proteção CSRF é fornecido às rotas; a factory rejeita authorities divergentes.
- Rotas de autenticação não aparecem sem OAuthFlow. Rotas de login/seleção de cliente só são montadas com port de seleção explícita; essa port não pode ser combinada com o portal legacy para evitar colisão com o handler existente.
- Colisões conhecidas de caminho/método são recusadas antes do registo do blueprint. O host não deve servir uma aplicação se a composição falhar.
- O template aponta para os endpoints do blueprint Core, e a shell mostra logout quando o host injeta o fluxo.
- A store Aegis não foi ligada automaticamente. A configuração do host continua responsável por fornecer ao fluxo um store apropriado, com consumo atómico, antes de qualquer OAuth operacional.

## Testes

Runner: dev/test.ps1, Windows, CPython 3.12.14, .venv da worktree e dependências locais G9.3; rede, subprocessos e SQLite operacional bloqueados pelo runner.

Resultado final após as adaptações de integração: 788 executados, 771 aprovados, 17 ignorados, zero falhas/erros. Os 17 ignorados incluem 10 testes Linux Filer e 7 testes legacy Email; não contam como aprovados. Testes dirigidos de rotas Core, CSRF/logout, template, catálogo extraído, store OAuth e evidência de paridade estão incluídos na suite.

O ensaio manual isolado de unittest fora do runner G9.3 falhou por não usar a raiz temporária controlada e recebeu PermissionError na limpeza do TEMP do Windows. Não é considerado validação; a suite oficial correu depois e passou.

## Matriz de estado

| Área | Evidência nesta G49 | Estado |
|---|---|---|
| Plugin Manager e quatro plugins | Suite consolidada e testes de composição existentes | Sintético aprovado; não avalia disponibilidade operacional. |
| Catálogo de módulos legacy | Valores, dependências, policies e seleções comparados com snapshot anterior à extração | Extração estrutural confirmada; handlers e vários inicializadores continuam legacy. |
| Rotas de autenticação Core | Factory montada apenas com dependência explícita; login admin e cliente sintéticos; logout CSRF | Interface de host demonstrada; não substitui nem liga auth.py operacional. |
| Estado OAuth | Store Aegis testada em SQLite descartável, atomicidade concorrente, replay e binding | Implementação disponível, mas sem wiring em auth.py; callback operacional continua pendente. |
| Paridade HTTP | Casos duplicados rejeitados; status, conteúdo específico, autorização, CSRF e efeitos reportados separadamente | Comparador mais rigoroso; cobertura não exaustiva nem paridade total. |
| Filer Linux | 10 testes ainda ignorados na Windows | NÃO VERIFICADO nesta G49. |
| Email legacy | 7 testes ainda ignorados | NÃO VERIFICADO nesta G49. |

## Riscos e bloqueios

1. O callback OAuth operacional em auth.py continua a usar a implementação anterior, não a nova store atómica. A correção do risco concorrente exige futura integração e revisão específica; nenhum OAuth Google foi iniciado.
2. O fluxo host-injetado pode montar rotas, mas não escolhe fornecedor, configuração, segredo ou estado persistente. Não há autorização para ativação operacional.
3. Rotas e operações de domínio ainda ausentes, métodos não verificados e diferenças de conteúdo continuam classificados nas matrizes de paridade; igualdade estrutural não equivale a equivalência funcional.
4. A extração do catálogo não desacopla os handlers nem authorities de clientes, permissões e delegações.
5. Testes Linux Filer e Email legacy continuam pendentes.
6. Hashes confirmam integridade local dos artefactos, não autenticidade de publicador.

## Parecer

Integração estrutural: GO para desenvolvimento local e sintético, condicionado à revisão Seth da candidata G49 final.
Segurança: GO condicionado para os casos sintéticos executados; OAuth operacional continua NO-GO.
Preservação funcional: sem regressões demonstradas na suite Windows; 17 testes permanecem sem execução.
Independência dos módulos: parcial; handlers legacy e authorities centrais continuam acoplados por adapters.
Paridade: incompleta; a candidata não é substituição comprovada do Dashboard publicado.
Publicação/operação: não avaliada e não autorizada.
