# G60 Prism — validação independente de instalação

## Âmbito e ambiente

Validação de wheels aprovadas em venvs locais descartáveis, sem serviços reais,
CTs, contas ou dados de clientes.

- Python: CPython 3.12.14, Windows AMD64.
- Dependências base: `requirements-win-amd64-cp312.lock`, instaladas com
  `--no-index --require-hashes` a partir de
  `C:\Users\Montas\Documents\47flare\wheelhouse\win-amd64-cp312`.
- SHA-256 do lock: `fc08a06181e872e0297c544e93843ff6dba40296f2db57989f84a88841b94b23`.
- Core testado: worktree Inter G60, SHA
  `a884371ac19a1f92dcf2f8743db7c72a8597baf7`.
- A origem do Core foi importada explicitamente; o checkout foi retirado de
  `sys.path` antes da descoberta do package Hosting instalado. Os templates
  comuns do host foram fornecidos separadamente, como exige a shell cliente.

## Artefactos verificados

| Distribuição | Commit de origem | Wheel | SHA-256 | `pip check` |
|---|---|---|---|---|
| Hosting 1.0.0 | Nexus `6560a1df37226791d8b64b0083edddabc4c058d3` | `C:\Users\Montas\Documents\47flare\release-lab\g60-hosting-artifacts\47flare_hosting_plugin-1.0.0-py3-none-any.whl` | `cc398a34cfd9cd8078ab90f1bdeac0572ba5fcdfff142fdd01aca76120cfde71` | passou com dependências completas |
| Example 1.0.0 | Forge `221b176315f1a6b83a62948db794c0c0ff78a730` | `C:\Users\Montas\Documents\47flare\release-lab\g60-forge-repro-e\47flare_example_plugin-1.0.0-py3-none-any.whl` | `70369f073eed59dc29a9e261ecac8ee44c6c67a3187cc7337b59072b1a6e6c10` | passou |

Os SHA-256 das wheels foram verificados antes da instalação. As wheels foram
fornecidas pelas respetivas frentes; Prism não as reconstruiu. A instalação
usou pip offline e `--no-deps`; as dependências da aplicação foram resolvidas
antes, exclusivamente pelo lock hash-pinned. Não foi usado índice Python
durante as instalações/execução destes ensaios.

## Resultados Hosting

Na venv com a wheel aprovada:

- **Instalado e desativado:** Core health HTTP 200; URL Hosting HTTP 404; o
  package `hosting_plugin` não foi importado.
- **Instalado e ativado:** listagem e detalhe renderizados com dados sintéticos;
  detalhe de outro alojamento devolveu 404; campos privados de caminho/base de
  dados não apareceram. O módulo carregado foi
  `...\venv\Lib\site-packages\hosting_plugin\__init__.py`, e não o checkout.
- **Jornada G59 com wheel instalada:** o teste
  `test_core_plugin_preserves_g58_login_hosting_isolation_and_revocation`
  passou **1/1**, cobrindo login/callback sintéticos, seleção de conta com CSRF,
  landing, lista, detalhe, isolamento e revogação entre pedidos. A composição
  foi forçada a `allow_source_tree=False`.
- **Remoção física:** depois de `pip uninstall 47flare-hosting-plugin`, uma
  composição que ainda pede Hosting registou-o como `missing`; Core health
  manteve HTTP 200, URL Hosting HTTP 404 e nenhum import ocorreu.
- **Dependência ausente:** numa venv separada, o lock foi instalado sem `tzdata`
  e a mesma wheel Hosting foi instalada sem dependências. `pip check` reportou,
  como esperado, `47flare-hosting-plugin 1.0.0 requires tzdata, which is not
  installed`. O resolver omitiu Hosting, não importou o package e o Core
  continuou saudável com a rota indisponível.

## Resultados do plugin Example

A wheel Example, independente de Hosting, foi instalada na sua própria venv e
validada pelo harness Forge, apontado ao Core G60 atual. **6/6 testes passaram**:

- Core sem fonte Example;
- wheel instalada mas desativada, sem import nem rota;
- ativação por `PluginDistributionSpec`, autorização Core e CSRF;
- autorização Core negada;
- compatibilidade Core incompatível rejeitada antes da factory;
- composition root modular com aprovação declarativa explícita.

Probes adicionais confirmaram que uma wheel instalada sem spec do host não é
auto-descoberta. Depois de remover fisicamente a wheel, a spec host-owned
produziu estado `missing`; Core health manteve HTTP 200 e não surgiu rota nem
import do package.

Os testes de composição da API `PluginDistributionSpec` na worktree Inter
passaram **5/5**. Não foram usados `source-tree fallback` ou imports de checkout
para os packages testados nas provas de wheel.

## Reexecução e limitações

As venvs de validação e os probes ficaram fora das árvores Git, em
`C:\Users\Montas\Documents\47flare\release-lab\g60-prism-hosting`,
`g60-prism-hosting-missing-tzdata` e `g60-prism-example`. Cada ambiente foi
criado com `python -I -m venv <venv>`, seguido por
`<venv>\Scripts\python.exe -I -m pip --isolated install --no-index
--find-links <wheelhouse> --require-hashes -r <lock>` e
`<venv>\Scripts\python.exe -I -m pip --isolated install --no-index
--no-deps <wheel>`. O ambiente de dependência ausente usou um lock sintético
sem `tzdata`. Os probes reproduzíveis estão em
`g60-prism-hosting/probe_hosting.py`,
`g60-prism-hosting/run_g59_installed_journey.py`,
`g60-prism-example/test_installed_example_plugin.py` e
`g60-prism-example/probe_example_absence.py`. Os logs e locks usados estão nos
mesmos diretórios. Cada prova usou um processo/venv separado quando precisava
verificar ausência de import.

O template `client_base.html` é uma dependência visual fornecida pelo host; não
é empacotado como propriedade de Hosting. A autorização e o isolamento de
alojamentos continuam a depender da `HostingReadPort` confiável filtrar e
revalidar a conta atual em cada chamada. A revogação durante uma leitura em
curso não foi demonstrada. Estes ensaios não autenticam o publicador das wheels:
`RECORD` e SHA-256 confirmam integridade local/identidade dos bytes, não autoria.
Não demonstram atualização/rollback operacional, instalação web, isolamento de
processo, nem paridade operacional com produção.

## Parecer Prism

**GO para distribuição/instalação offline e funcionalidade sintética destas
wheels no Core G60 testado.** **NO-GO operacional** para ativar Hosting com
provider real até haver prova de isolamento por conta e revogação no ponto de
uso; a instalação de uma wheel não equivale à aprovação/autenticidade do
publicador nem ativa o plugin automaticamente.
