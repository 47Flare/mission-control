# G44-I — Relatório técnico intermédio do loader

## Base e âmbito

- Branch: `integration/g44-loader`
- Base G43: `d17633d964aefbadf0c75bff5ea1c653a69689c3`
- Âmbito: imports de código Python dos plugins resolvidos pelo loader Core G41.1.
- Este relatório não certifica autenticidade do publicador nem a segurança do processo anfitrião.

## Reprodução G43-A

Foi reproduzido, numa distribuição sintética descartável e sem executar payload perigoso, o cenário de cache timestamp-based do CPython:

```text
source_hash_verified=True
pyc_header_timestamp_and_size_match=True
executed_value=tampered-pyc
tampered_bytecode_executed=True
```

A fonte permaneceu válida segundo o hash local, mas um `.pyc` adulterado com timestamp e tamanho compatíveis foi executado pelo mecanismo normal de import. A ocorrência demonstra divergência entre o conteúdo verificado e o código executado; não demonstra que caches normais sejam rejeitados.

## Correção

O loader instala um `MetaPathFinder`/`Loader` para o package superior de cada distribuição autorizada. A tabela de módulos Python é derivada dos ficheiros registados pela distribuição. Em cada import, incluindo submódulos importados durante a factory e imports tardios, o loader:

1. lê os bytes da fonte registada;
2. valida o hash RECORD desses mesmos bytes;
3. confirma que o caminho continua dentro da raiz do package;
4. compila diretamente os bytes verificados e executa o objeto de código resultante.

Os ficheiros `.pyc` em `__pycache__` são ignorados para execução e não são necessários para a descoberta do código. A entrada do importer permanece ativa para cobrir imports tardios. Imports sob o prefixo do plugin que não constem do mapa de fontes são recusados. Recursos de package continuam disponíveis através do leitor de recursos.

O caminho do Plugin Manager para carregar entry points usa agora `load_verified_plugin`; as verificações G41.1 de distribuição, manifesto, RECORD, localização e entry points mantêm-se.

Esta opção foi escolhida em vez de desativar caches globalmente: não depende de `-B`, não afeta outros packages da aplicação e garante que os bytes compilados são os mesmos bytes cuja integridade local foi verificada.

## Modelo de ameaça e limites

Protege contra divergência causada por `.pyc` legítimo, obsoleto ou adulterado, incluindo cache criado após a instalação, para código-fonte Python pertencente aos packages verificados e carregado através do importer do Core.

Pressupõe que o processo anfitrião, o Core e o mecanismo de import não foram previamente comprometidos. Um atacante com execução arbitrária dentro do processo pode alterar `sys.meta_path`/`sys.modules`, modificar memória ou executar código por mecanismos fora deste loader. RECORD e hashes locais detetam inconsistências com os metadados instalados, mas não autenticam o publicador: um atacante que substitua conjuntamente os ficheiros e os metadados de instalação não é detetado por uma assinatura de origem, pois esta solução não introduz nem afirma possuir tal assinatura. Código nativo, extensão binária, `exec` explícito de conteúdo externo e recursos interpretados como código fora do fluxo de imports não são abrangidos. A proteção não é uma garantia de integridade absoluta.

## Validação

- Probe G43-A sintético: reproduzido antes da alteração; o mesmo marcador foi bloqueado pela execução a partir da fonte verificada após a alteração.
- `tests.test_plugin_distributions`: 21 testes aprovados, com bytecode normal ativo.
- Suite `dev/test.ps1`: 635 testes executados, 618 aprovados, 17 ignorados, zero falhas/erros.
- Os 17 ignorados permanecem separados: 10 testes Filer que requerem Linux e 7 testes Email legados mantidos desativados.
- Cinco wheels instalados numa venv descartável através da wheelhouse offline autorizada: Activity 1.0.2, Filer 1.0.1, Maily 1.2.0, SQL-Eler 1.0.0 e Ticker 1.0.1. Em dois processos Python novos, com bytecode ativo, todas as factories e recursos foram descobertos/carregados; foram observados 69 ficheiros `.pyc` gerados pelas instalações.
- `pip check`: sem dependências incompatíveis no ambiente descartável.
- Não foram contactados serviços externos, CTs, Stalwart ou MariaDB.

## Proveniência das distribuições testadas

Os SHA-256 dos wheels coincidiram com os valores do manifesto G41.1 disponível localmente:

| Distribuição | Versão | SHA-256 do wheel |
|---|---:|---|
| Activity | 1.0.2 | `64dba6e4d97c6518cfe4033ef9a9f4658167d15abebfbb29cf82b631395bdc53` |
| Filer | 1.0.1 | `4f5f7d42ca02328a92007ad64f32cbfe76453b5f778821ba363f169fe888bee7` |
| Maily | 1.2.0 | `4c3b9a22e42ff796a7224e50c5b4b865cf8ac45858918773668a0450a59f7630` |
| SQL-Eler | 1.0.0 | `1540e2857e33352ffb0a8abf64e3f51ba21675fb2ac0e465156f8b1114ac77cf` |
| Ticker | 1.0.1 | `e9f02502810ca9d21e32e13a6d9e7b5ce869f88522a214abdd6ae41ad0e81a9e` |

Os hashes confirm igualdade com os artefactos locais descritos no manifesto, não autenticidade externa do autor. O manifesto não identifica commits de origem para SQL-Eler e Ticker.

## Estado das outras entregas

As branches `feature/g44-core-host` (Forge) e `feature/g44-dashboard-parity` (Vega) existem em worktrees distintas. Foram apenas inventariadas; não houve leitura ou alteração do respetivo conteúdo nesta fase, nem integração. A missão B fica pendente de revisão das entregas e manifestos.
