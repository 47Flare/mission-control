# G48-P — Validação de paridade HTTP e rotas

## Proveniência

- **Branch/worktree:** `feature/g48-http-parity` / `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-prism`
- **HEAD de base:** `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9` (G47)
- **Escopo:** comparador, harness HTTP sintético, contrato de testes e relatório. Sem alteração de handlers, políticas de autorização, módulos funcionais, autenticação, shell ou serviços.
- **Referência da classificação:** `docs/core/G47-P-REPORT.md`; snapshots estruturais G47 fornecidos pela worktree do Inter em `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-inter\devdata\g48-baseline-parity`.
- **SHA-256 `legacy.json`:** `F06DD693456FF48726B777DB7340671FE7687669EFC9AD59FB42CABA62AEDE21`
- **SHA-256 `modular.json`:** `ACBA9167447A17A71695DE045AD5C4C0CD353D461D9AD3F6ED38964CE77C785C`
- **SHA-256 baseline HTTP sintético:** `1235F868393FECF02AB22EEC54B0F1DBC63D32518C62BDE2150E22125418CCCD`

## Resultado no baseline G47

- Os snapshots contêm **52 pares rota/método** classificados: 20 dependências do harness modular, 6 aliases de endpoint, 12 rotas de autenticação legacy ausentes, 10 funcionalidades ausentes no snapshot modular, 2 substituições de logout do laboratório e 2 diferenças de autorização/CSRF do quick action.
- A comparação por grupo resulta em 28 diferenças intencionais de harness/alias/laboratório, 22 lacunas observadas e 2 pontos para rever política. A matriz é estrutural: presença de rota não prova funcionalidade nem paridade HTTP.
- O diff do Plugin Manager reporta zero diferenças de política nesse par de snapshots. Isto não demonstra que os handlers executem decisões de autorização equivalentes.
- A captura HTTP usa dados sintéticos e perfis/permissões/contextos controlados, cobre ambos os bootstraps e compara status, endpoint, marcadores semânticos de conteúdo, autorização, CSRF, isolamento e navegação. No baseline contra si próprio, **102/102 casos ficaram inalterados**.
- Uma falha do primeiro comparator foi corrigida: casos com o mesmo contexto e caminho, mas com diferentes sondas, eram colapsados porque `probe` não fazia parte da chave. A chave agora inclui a sonda; os 102 casos são preservados.

## Repetição

Com Python e dependências de desenvolvimento instaladas, na raiz desta worktree:

```powershell
$env:FLAREBO_LAB='1'
$env:FLAREBO_LAB_ROOT=(Resolve-Path devdata).Path
$env:TEMP=$env:FLAREBO_LAB_ROOT; $env:TMP=$env:TEMP
$env:PYTHONPATH="$PWD;$PWD\tests"
$env:G48_BASELINE_DIR='C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-inter\devdata\g48-baseline-parity'
python -m unittest test_g48_parity test_g48_parity_http -v
python dev/compare_compositions.py `
  "$env:G48_BASELINE_DIR\legacy.json" "$env:G48_BASELINE_DIR\modular.json" `
  --before-http tests/fixtures/g48_http_baseline.json `
  --after-http devdata/g48-http-current.json `
  --baseline-legacy "$env:G48_BASELINE_DIR\legacy.json" `
  --baseline-modular "$env:G48_BASELINE_DIR\modular.json" `
  --matrix-output devdata/g48-route-matrix.md `
  --output devdata/g48-report.json --quiet
```

Executado com o Python do ambiente de desenvolvimento da worktree G46: **7 testes aprovados**. O comparador reportou 52 diferenças rota/método, 0 diferenças estruturais de política, 16 diferenças de módulos/dependências, 3 diferenças seguras de configuração, 2 diferenças de navegação e 102 casos HTTP inalterados. `equal=False` é esperado e não é um critério de aprovação.

## Limites e trabalho pendente

- Esta execução caracteriza o baseline G47 e valida o harness; ainda não é a comparação depois da integração dos contributos G48.
- Os marcadores de conteúdo sintético e os perfis locais não verificam serviços reais, OAuth operacional, clientes reais ou persistência de produção. Nenhum serviço real foi contactado.
- O harness verifica alguns casos de recusa e isolamento de tickets, mas não substitui uma análise de todas as decisões de autorização por rota, método, papel e contexto.
- Após a integração no branch do Inter, repetir a captura e a matriz com o mesmo baseline G47. Classificar cada linha como resolvida, intencional, diferença de política, lacuna ou não verificada; não inferir resolução apenas da montagem da rota.

## Comparação pós-integração — monitoring opt-in

- **Composição central observada:** `integration/g48-convergencia` em `361a2100a76ddf60e77b13973f8cca5b2767e9a0` (`Mount synthetic monitoring through modular host`), worktree limpa na verificação.
- **Modo exercitado:** app modular recriada sobre a mesma base SQLite sintética, com `include_legacy_monitoring=True`, `include_legacy_dashboard=True`, `FLAREBO_LAB=1` e o port `legacy-monitoring-monitor` local/sintético. A instância legacy não foi alterada. O runner operacional não foi modificado nem executado com a opção.
- **Perfis HTTP:** admin, client A, client B e delegate, com as mesmas identidades, permissões e contextos congelados. A chave de comparação inclui bootstrap, perfil, permissões, contexto, serviços, método, caminho e probe.
- **Cobertura:** 102 casos, observando status, endpoint e marcadores sanitizados de conteúdo, autorização, CSRF, isolamento e navegação.

### Resultado das 52 linhas G47

| Resultado | Linhas | Detalhe |
|---|---:|---|
| Resolvidas por HTTP e conteúdo | 2 | `GET /dashboard/domains` e `GET /dashboard/incidents/<incident_id>`, perfil admin, HTTP 200 e marcador de domínio sintético. |
| Métodos montados, conteúdo não verificado | 4 | HEAD e OPTIONS das duas leituras; status 200, mas sem conteúdo que prove a feature. Não contam como resolvidas. |
| Lacunas restantes | 16 | 12 métodos de autenticação legacy, 2 POST de alerts e 2 POST de recipients. |
| Diferenças intencionais | 28 | Harness, aliases e substituições de laboratório já classificadas no G47. |
| Revisão de política pendente | 2 | Quick actions/CSRF continuam a exigir revisão; não foram alterados. |

As **3 linhas adicionais** da matriz pós-integração são `GET`, `HEAD` e `OPTIONS /auth/google/callback`, presentes apenas na composição legacy atual e fora do inventário congelado G47. Permanecem `not_verified`; não foram tratadas como resolvidas nem somadas às 52 linhas de origem.

### Autorização e deltas estruturais

- Dos casos HTTP, **75 ficaram inalterados**, 3 tiveram mudança de navegação, 2 foram resolvidos, 4 ficaram montados sem conteúdo verificado e 18 passaram de rota ausente para recusa 403 nos perfis client A, client B e delegate. Cada um desses três perfis teve seis recusas (GET/HEAD/OPTIONS nas duas leituras). Não houve aceitação de CSRF inválido e os casos de isolamento de tickets continuaram verdadeiros.
- O modular expõe **6 diferenças de policy** novas, uma por método (GET/HEAD/OPTIONS) em cada leitura, todas com `admin:monitoring-view`. É a policy esperada da opção superadmin; a comparação estrutural deixa o delta visível em vez de o ocultar.
- Deltas comparativos observados: 46 diferenças rota/método entre as duas composições atuais; 17 diferenças de módulos/dependências (eram 16 no baseline, incluindo a fonte opt-in de monitoring); 1 diferença de configuração segura (eram 3); 1 diferença de navegação de cliente (eram 2). A diferença de navegação mostra `/dashboard/client/` apenas no legacy e `/dashboard/`, `/dashboard/select-account` e `/dashboard/tickets` no modular.
- O resumo estrutural do inventário é 28 intencionais, 16 lacunas, 2 resolvidas por HTTP, 4 montadas sem conteúdo verificado, 2 revisões de policy e 3 novas linhas não verificadas — 55 linhas no relatório pós-integração, das quais 52 pertencem à matriz congelada G47.

### Repetição pós-integração

Repetição independente a partir da worktree central: `FLAREBO_LAB=1`, `FLAREBO_LAB_ROOT` a apontar para um diretório sintético descartável, `G48_BASELINE_DIR=devdata/g48-baseline-parity`, `G48_INCLUDE_LEGACY_MONITORING=1`, `PYTHONPATH=tests`, depois `python -m unittest test_g48_parity test_g48_parity_http -v`. Esta repetição não usa `G48_TARGET_ROOT` nem a raiz do Prism em `PYTHONPATH`. Para imprimir também caminhos e hashes efetivamente importados, definir `G48_REPORT_FIXTURE_PROVENANCE=1`. Para gerar snapshots e a captura comparada, a fixture Prism pode ser executada a partir da central com `G48_TARGET_ROOT` apontado para a central, `PYTHONPATH` contendo apenas `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-prism\tests` e saídas locais em `devdata` do Prism; não acrescentar a raiz do Prism ao caminho. Separar depois as snapshots `legacy` e `modular` e executar `dev/compare_compositions.py` com os snapshots congelados G47 e `tests/fixtures/g48_http_baseline.json`.

### Proveniência da navegação Activity

A primeira repetição após integrar o comparator obteve 70 casos inalterados e 8 mudanças de navegação. A captura carregava `test_panel.py` da worktree central, mas `PYTHONPATH` também continha a raiz do Prism. Como ambas as raízes incluem `activity_plugin`, o carregador seguro do plugin rejeitou a origem duplicada (`PluginDistributionError`) em legacy e modular; `/dashboard/activity` ficou ausente nessa execução. O erro era do caminho de importação do harness, não da fixture `test_panel.py`.

A repetição corrigida manteve apenas `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-prism\tests` em `PYTHONPATH`, com a worktree central como diretório de execução. Proveniência confirmada:

- **Fixture efetivamente importada:** `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-inter\tests\test_panel.py`
- **SHA-256 de `test_panel.py`:** `FCA71F347E52B45EA1320B94384905BC2375295D591C940C56471E7FAD9C3A5F`
- **Composição central importada:** `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-inter\legacy_dashboard_composition.py`
- **SHA-256 de `legacy_dashboard_composition.py`:** `D387FFBFDCBB69E9EF49F2AF408EE06803E084D0D82036E33076F25F881D6186`
- **Estado `legacy-activity`:** `enabled` em ambas as composições; `/dashboard/activity` está presente na navegação legacy e modular pós-captura.

Com a origem validada, o resumo corrigido é **75 unchanged / 3 navigation_change**, além de 2 resolvidas, 4 montadas sem conteúdo verificado e 18 recusas esperadas. A comparação válida não mascara a falha da execução inicial; o caminho de importação foi corrigido e a origem da fixture ficou confirmada.

O capture pós-integração passou contra o commit central limpo `361a210`; os **9 testes** passaram tanto na repetição Prism como na reprodução independente a partir da worktree central sem `G48_TARGET_ROOT`. As evidências pós (102 casos HTTP, duas snapshots estruturais e matriz JSON/Markdown) foram geradas em `devdata` local e não são fixtures com dados de produto. SHA-256:

- `g48-http-after.json`: `54A8D6B3EEA1CC92DF426653C7D0C76539E6B3670B3B5E43C2A9A0DC6B05266D`
- `g48-structure-after.json`: `734718C9D4190B6E2417CD487EDA1089AB0E9AE6C133B55544E6EA3247308CEF`
- `g48-after-legacy.json`: `614C716478BE54DBFEFA3DC554BCAEAE2F01D9B2F6CDD3AEBF6EDC0B0E0B2D85`
- `g48-after-modular.json`: `1641BC66012099586484D5D3A69D06619CCC75CEFCA6EF3443FEAB4738585D7F`
- `g48-report-after.json`: `6102F3420741D8DAE6EF0E47C48BC8BB7EF7EDAF36A51CE78B36D26B9F43278C`
- `g48-route-matrix-after.md`: `DFEA4ADB8D514D7CB2DAF160712F5D49A875C95A8F6D8674A9FA176849E667C2`
