# G41-I — Distribuições verificáveis

## Resultado

Foi criado o loader de distribuição verificável para o Plugin Manager existente,
sem criar um segundo manager nem alterar Core API `1.1.0`. A worktree parte do
commit G40 `d2f737e88ef21c46a0b9629672db662ffa6199f0`, na branch local
`integration/g41-verifiable-distributions`.

A referência G40 fornecida diz respeito à branch
`integration/g40-independent-modules`. A worktree G40 correspondente estava
limpa nesse SHA. Foram lidos `G40-I-REPORT.md`, `G40-integration-manifest.json`,
`G40-DEPENDENCY-INVENTORY.json`, o contrato Core e o workflow. Não foi encontrado
um relatório G40-A na árvore ou documentação G40 disponível; essa revisão
independente não pôde ser consultada e não é presumida como concluída.

## Loader e contrato

O catálogo Core continua fechado e fixa distribuição, ID, manifesto, nome/valor
do entry point, módulo e capabilities. Para uma distribuição instalada, o
resolver agora:

- rejeita distribuição ausente ou duplicada pelo nome canonicalizado;
- exige metadata `METADATA` e `entry_points.txt` presentes e cobertos pelo
  `RECORD` local;
- exige um único entry point `47flare.core.plugins` e igualdade exata com o
  catálogo e com o manifesto;
- exige que `project.version` e a versão do manifesto coincidam;
- verifica hashes `RECORD` de código e de todos os recursos dentro do package,
  incluindo manifesto e templates;
- exige instalação em `purelib`/`platlib` do interpretador e rejeita shadowing,
  duplicados em `sys.path`, import hooks com origem diferente e ficheiros
  removidos/adulterados;
- carrega pelo `EntryPoint.load()` e confirma a origem real do módulo antes de
  chamar a factory.

O fallback para source tree fica desligado por omissão; o host de laboratório
tem de o pedir explicitamente. Um pacote instalado presente mas inconsistente
não cai para source fallback. O fallback de source tree também verifica a origem
do módulo e não é tratado como prova de instalação. Hashes `RECORD` detetam
alterações locais ao artefacto instalado, mas não autenticam quem construiu ou
publicou a wheel.

O contrato comum está em `docs/core/DISTRIBUTION_CONTRACT_V1.md`. Activity,
Ticker e SQL-Eler declaram o grupo e factory de entry point. A disposição do
package Activity e Ticker foi alinhada com os projetos cuja raiz é o package.
SQL-Eler instala-se como `sql_eler`; o checkout continua a importá-lo como
`plugins.sql_eler`, e o manifesto/catálogo apontam para o import instalado.
Filer e Maily continuam sem `pyproject.toml` nesta base; não são afirmados como
distribuições instaláveis e mantêm source mode explícito apenas no laboratório.

## Activity: build e prova de distribuição

Ambiente de build/teste: Windows AMD64, CPython 3.12.14, `uv 0.13.5`. As wheels
foram criadas em `release-lab`, fora das worktrees e não são versionadas:

| Distribuição | Origem | SHA-256 da wheel |
|---|---|---|
| Activity 1.0.0 | código do commit G40 `70d2f39c16004f9243169e4f5841428116dfd748`; só metadados de packaging ajustados na cópia temporária | `0be6d077624555f62945edfec9bb93258f812488f39385a73c1f71ea55f0daba` |
| Activity 1.0.2 | package G41 | `64dba6e4d97c6518cfe4033ef9a9f4658167d15abebfbb29cf82b631395bdc53` |

As duas wheels foram instaladas numa venv descartável com `uv pip --offline`,
sem dependências obtidas durante a instalação. A dependência Flask 2.2.5 e as
dependências transitivas vieram da wheelhouse Windows CPython 3.12 aprovada;
`uv pip check` passou. O package foi carregado pela entry point da distribuição
e `activity_plugin/templates/activity_plugin/activity.html` foi renderizado:

| Estado instalado | Render normal | `page=999` | Resultado |
|---|---:|---:|---|
| Activity 1.0.0 | 200 | 200 | comportamento anterior reproduzido |
| Atualização Activity 1.0.2 | 200 | 404 | correção observada após atualização |
| Rollback Activity 1.0.0 | 200 | 200 | versão e comportamento anteriores restaurados |
| Package desinstalado | sem source | — | Activity omitida; Core sem plugins continua disponível |

O loader validou distribuição, entry point, módulo, manifesto e hashes `RECORD`
em cada arranque sintético. A instalação/atualização/rollback não tocou em Git,
serviços ou dados persistentes.

## Ticker e SQL-Eler

Ticker 1.0.1 e SQL-Eler 1.0.0 também foram construídos e instalados a partir de
wheels locais na venv descartável. O Plugin Manager enumerou apenas as duas
distribuições presentes, validou os respetivos manifests/RECORD e carregou as
factories `TickerCoreV1Adapter` e `SqlElerCorePlugin`. A ausência de Activity
continuou reportada corretamente nessa fase.

| Distribuição | SHA-256 da wheel |
|---|---|
| Ticker 1.0.1 | `e9f02502810ca9d21e32e13a6d9e7b5ce869f88522a214abdd6ae41ad0e81a9e` |
| SQL-Eler 1.0.0 | `1540e2857e33352ffb0a8abf64e3f51ba21675fb2ac0e465156f8b1114ac77cf` |

Não foram registados blueprints SQL, iniciados workers, conectados transportes
nem carregados drivers MariaDB. O teste limita-se a verificar carregamento de
factory sem ativar o lifecycle operacional.

## Testes e validação

- Testes de distribuição, catálogo Core, composição legacy e SQL: **50
  aprovados**, sem falhas.
- Suite `dev/test.ps1`, runner G9.3: **621 executados; 604 aprovados; 17
  ignorados; zero falhas/erros; zero falhas esperadas**.
- `uv pip check`: passou na venv de testes e na venv de distribuição.
- Wheels Activity, Ticker e SQL-Eler: build bem-sucedido; recursos incluídos e
  verificados pelo loader instalado.
- Os 17 testes ignorados mantêm-se pendentes conforme a suite G40; não foram
  classificados como aprovados.

## Alterações, limites e estado operacional

Ficheiros alterados incluem o resolver de provenance, integração do loader com
`core/plugin_sources.py` e Activity legacy, metadados mínimos de packaging de
Activity/Ticker/SQL-Eler, correção do nome de import SQL-Eler instalado, testes
negativos/positivos e este contrato/relatório. Os contratos de autorização,
CSRF, allowlist, capabilities, lifecycle e travas operacionais permanecem no
Plugin Manager existente; não se ativaram operações Stalwart, MariaDB, Filer ou
Ticker.

O installer/lock continua responsável por resolver intervalos de versão e
marcadores PEP 508 das dependências; o loader confirma que dependências
obrigatórias incondicionais estão presentes. O modo source checkout é útil para
laboratório, mas não é prova de identidade de distribuição. `RECORD` não prova
autenticidade do publisher. A instalação deve continuar limitada a artefactos
revistos e aprovados.

Não foram alteradas worktrees de agentes, branches históricas, `main`, `develop`
ou a worktree G40. Sem push nem publicação. O commit G41 local e o estado Git
final são registados na entrega do integrador após a validação documental.
