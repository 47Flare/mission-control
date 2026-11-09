# G44-I — Consolidação Inter, Forge e Vega

## Identidade

- Base G43: `d17633d964aefbadf0c75bff5ea1c653a69689c3`.
- Branch: `integration/g44-loader`.
- Commit intermédio do loader: `a06fa3f816569fe05b678bd573f376d3358a4b26`.
- Forge: `feature/g44-core-host`, commit `0b1ad93229f64e76a05e6c3ea66163ba2d0d22a8`.
- Vega: `feature/g44-dashboard-parity`, commit `0a929424ab37c4dec1189755105ca0153f4e31e0`.
- A proveniência por caminho, blob Git e SHA-256 está em `G44-integration-manifest.json`.

## Integração seletiva e revisão

Foram integrados os 4 ficheiros do loader Inter, 7 ficheiros da entrega Forge e 4 ficheiros da entrega Vega. Treze ficheiros coincidem byte a byte com os blobs das origens. Dois foram adaptados:

- `core/authlib_google.py`: converte os claims validados pelo adapter para `VerifiedOAuthIdentity`. O contrato de `CoreOAuthFlow` mantém-se estrito e não passa a converter mappings genéricos em identidades.
- `tests/test_core_host_adapters.py`: acrescenta regressão negativa que confirma a rejeição de resposta provider não tipada antes da resolução da identidade.

As worktrees Forge e Vega apresentaram alterações locais não commitadas em verificações concorrentes. Para não misturar trabalho em curso, foram integrados apenas os conteúdos dos commits identificados acima; os deltas não commitados não foram inspecionados nem incorporados. Nenhuma das worktrees de origem foi modificada pelo integrador.

## Avaliação

| Dimensão | Parecer | Evidência e limite |
|---|---|---|
| Loader / integridade local | Aprovado no modelo definido | Fonte RECORD verificada antes da compilação e nos imports tardios; caches `.pyc` não são executados. Não autentica o publicador nem protege processo já comprometido. |
| Integração estrutural | Aprovada | Mudanças seletivas das duas origens; Core API 1.1.0 preservada. |
| Segurança OAuth e sessões | Aprovada para os casos sintéticos testados | Core continua a aceitar apenas `VerifiedOAuthIdentity`; adapter Authlib e lifecycle foram testados com fakes. Google real, credenciais e callback operacional não foram usados. |
| Preservação funcional | Sem regressões demonstradas | Suite central combinada: 646 executados, 629 aprovados, 17 ignorados, zero falhas. |
| Paridade do Dashboard | Parcial | Pesquisa, pins, navegação montada e fluxos de contexto cobertos por testes HTTP sintéticos. O inventário Vega não compara todas as rotas e páginas legacy nem todas as combinações de permissões. |
| Independência modular | Parcial | O host/lifecycle e a shell modular são partilhados; vários handlers, autorização e inicializadores continuam nos módulos legacy. |
| Preparação operacional | Não avaliada/aprovada | Não houve serviços reais, CTs, publicação, OAuth real ou validação operacional. |

## Testes

- Loader adversarial: 21 aprovados, bytecode ativo, incluindo cache timestamp/tamanho correspondente, cache obsoleto, criação posterior, submódulos e imports tardios.
- Core/OAuth/paridade HTTP: 23 aprovados, incluindo rejeição de identity mapping não tipado, sessões, CSRF, navegação, pesquisa, pins, troca de contexto, revogação e plugin ausente.
- Suite completa `dev/test.ps1`: 646 executados, 629 aprovados, 17 ignorados, zero falhas/erros.
- Cinco distribuições instaladas em venv descartável e carregadas em processos novos com bytecode normal: Activity, Filer, Maily, SQL-Eler e Ticker. Os wheels coincidem com os hashes registados no manifesto G41.1 local; esse facto não prova a identidade do publicador.
- `git diff --check`: sem problemas.

Os 17 ignorados são 10 testes Filer que requerem Linux e 7 testes Email legados mantidos desativados. Não contam como aprovados.

## Travas e pendências

Não foram ativadas operações Stalwart, MariaDB, transporte Ticker, leitura/escrita operacional Filer ou workers. Os testes usaram fixtures e serviços falsos. A paridade integral com a versão publicada, testes Linux Filer e OAuth operacional continuam pendentes de missões e ambientes próprios.
