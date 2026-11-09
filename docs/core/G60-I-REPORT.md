# G60 — Hosting distribuível e SDK funcional

## Estado da candidata

- Branch: `integration/g60-hosting-distribution`
- Base G59: `bfcf6fb4521d51fc216f5194472774f74413624d`
- HEAD de código antes deste relatório: `d7812d9b14ac6a1926bfc6b2f673ccb7fec6aa09`
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g60-inter`
- Plataforma testada: Windows AMD64, CPython 3.12.14.
- Estado: **GO condicionado para instalação offline e desenvolvimento sintético; NO-GO operacional**.

## Entregas integradas

- **Inter:** extensão do catálogo Core através de `PluginDistributionSpec` declarativo, fornecido pelo composition root confiável. Reutiliza o resolver, verificador RECORD e importer existentes. Não percorre entry points arbitrários, não concede capabilities a partir do manifesto e não ativa automaticamente fontes instaladas. O host tem de aprovar o spec e escolher o ID em `enabled_plugins`.
- **Nexus:** Hosting 1.0.0 distribuível. A correção `root_path` usa a origem do package verificado; declara `tzdata` como dependência para os templates e timezone em Windows.
- **Forge:** SDK v1 parcial, script de build offline e plugin externo `47flare-example-plugin` 1.0.0. A wheel usa `importlib.resources` para localizar recursos com o importer verificado, e as rotas usam as políticas Core/CSRF.
- **Prism:** ensaio independente de instalação e execução das duas wheels em venvs descartáveis; relatório em `G60-PRISM-REPORT.md`.

Commits de origem: Nexus `6560a1df37226791d8b64b0083edddabc4c058d3`; Forge `221b176315f1a6b83a62948db794c0c0ff78a730` e correção documental `244ba35784cff9d804d7d681a52eb2eb8e98a4b5`; Prism `d337da3222bd92c717ca183f771ecb15662d2595`. Os deltas foram aplicados seletivamente; o contrato Core de Inter está nos commits da candidata e não foi atribuído aos especialistas.

## Distribuições e instalação

| Plugin | Wheel | SHA-256 | Resultado |
|---|---|---|---|
| Hosting 1.0.0 | `release-lab/g60-hosting-artifacts/47flare_hosting_plugin-1.0.0-py3-none-any.whl` | `cc398a34cfd9cd8078ab90f1bdeac0572ba5fcdfff142fdd01aca76120cfde71` | instalada offline; `pip check` passou com dependências completas |
| Example 1.0.0 | `release-lab/g60-forge-repro-e/47flare_example_plugin-1.0.0-py3-none-any.whl` | `70369f073eed59dc29a9e261ecac8ee44c6c67a3187cc7337b59072b1a6e6c10` | dois builds offline determinísticos com o mesmo hash; instalada offline; `pip check` passou |

O lock de runtime CPython 3.12 usado pelo Prism tem SHA-256 `fc08a06181e872e0297c544e93843ff6dba40296f2db57989f84a88841b94b23`. Os ambientes e artefactos estão fora das worktrees. A identidade/hash dos bytes da wheel foi confirmada antes da instalação; isto não autentica o publicador.

## Estados e jornada verificados

**Hosting:** instalado/desativado (Core health 200, rota 404 e nenhum import); instalado/ativado (listagem e detalhe sintéticos); alojamento de outra conta recusado; campos privados ausentes; removido fisicamente (Core continua saudável e plugin `missing`); dependência `tzdata` ausente (resolver não importa Hosting e Core permanece saudável). A origem do módulo ativo foi confirmada em `site-packages`, não no checkout.

A jornada G59 completa, usando a wheel Hosting e `allow_source_tree=False`, passou **1/1**: login/callback sintéticos, seleção com CSRF, landing, listagem, detalhe, isolamento e revogação entre pedidos.

**Example:** wheel instalada descoberta apenas quando o host fornece o `PluginDistributionSpec`. Passaram **6/6** testes de package instalado: Core sem fonte Example; instalado mas desativado sem import/rota; ativação; autorização e CSRF; negação Core; incompatibilidade rejeitada antes da factory; composição modular explícita. Probes confirmaram que a wheel não é auto-descoberta sem spec, e que, após remoção, uma spec pendente não impede o Core.

## Testes consolidados

- Testes Core dirigidos para specs host-owned: **5/5**.
- Testes Hosting dirigidos reportados pelo Nexus: **10/10**; catálogo Core **14/14**.
- Testes de instalação do Example reportados por Forge/Prism: **6/6**.
- `dev/test.ps1` (runner G9.3, isolamento de rede/processos/SQLite): **913 executados; 896 aprovados; 17 ignorados; 0 falhas/erros**.
- `git diff --check` e validação de hashes do manifesto: executar no fecho documental.

Os 17 testes ignorados continuam pendentes e não contam como aprovados. Não foram usados CTs, serviços reais, credenciais ou dados de clientes.

## Segurança, limites e dependências

O loader mantém verificação da distribuição, entry point exato, RECORD, localização, shadowing e importação de bytes verificados. `PluginDistributionSpec` é configuração aprovada pelo host, não metadata auto-declarada pelo plugin. Instalar uma wheel não a aprova nem ativa. Alterar o estado exige uma composição/processo novo; não existe hot-unload nem gestão persistente pelo Dashboard.

O SDK é **PARCIAL**: existe package de exemplo, build offline, instalação, ativação/desativação por composição e documentação reproduzível. Não existe instalação por upload, gestão administrativa persistente, sandbox de processo nem rollback operacional. O plugin continua a correr no mesmo processo do Core.

Hosting não usa handlers legacy diretamente. A página utiliza a shell/template `client_base.html` fornecida pelo host, e a leitura depende de uma `HostingReadPort` host-owned. Esta porta tem de filtrar e revalidar a conta ativa em cada chamada; o Core route guard autoriza `hosting:view`, mas não prova sozinho a propriedade do recurso. A revogação durante uma leitura concorrente também não foi demonstrada. Não ligar provider operacional sem essas provas. Não há paridade operacional com o Dashboard publicado demonstrada.

## Auditorias independentes e próximo marco

O parecer Prism é **GO condicionado** para distribuição offline e validação sintética, e **NO-GO operacional**. As auditorias finais Aegis e Seth foram concluídas sobre o SHA candidato `93f951d396bff37535888b265046662c8c142314` (este commit de relatório/manifesto documenta o resultado; não altera o código auditado).

Seth repetiu a validação das duas wheels pelos hashes registados, instalou-as offline em ambientes descartáveis com o lock aprovado e confirmou `pip check`. Verificou Hosting ativo/desativado/ausente, isolamento sintético, a jornada G59 instalada (1/1), Example (6/6), distribuição/spec Core (5/5) e loader adversarial (21/21). Aegis fez revisão estática independente. Nenhuma das auditorias encontrou bloqueio crítico para uso offline/sintético.

**Bloqueio P2 para qualquer uso operacional:** a `HostingReadPort` tem de filtrar e revalidar a conta atual em cada leitura; não existe prova de um adaptador operacional nem da revogação durante uma leitura em curso. Não ligar um provider real antes de fechar este gate.

Limitações adicionais registadas pelos auditores:

- **P2 — Recursos empacotados:** RECORD/proveniência são verificados na composição/importação, mas o Flask pode servir templates posteriormente através do `root_path` sem voltar a verificar os bytes em cada leitura. O modelo atual assume diretórios de instalação imutáveis; a proteção contra alteração local posterior não foi demonstrada.
- **P3 — Reprodutibilidade de build Hosting:** as versões de ferramentas usadas foram registadas, mas falta um lock/script de build que fixe e valide o ambiente de construção.
- **P3 — Diagnóstico:** uma distribuição presente mas inválida pode ser omitida em modo fail-closed e aparecer como `missing`, sem distinguir claramente a causa de invalidez.
- **P3 — Documentação SDK:** os comandos de build foram generalizados para caminhos relativos ao checkout; o caminho absoluto específico da máquina foi removido.

O loader valida integridade local e proveniência segundo o contrato, não autenticidade do publicador, e plugins continuam no mesmo processo do Core (sem sandbox de processo). Os 17 testes ignorados continuam pendentes; a suite completa reportada foi 913 executados, 896 aprovados, 17 ignorados e zero falhas, sem reprodução pelas auditorias finais. O próximo trabalho deve decidir e testar o contrato da `HostingReadPort`, clarificar a fronteira de confiança dos recursos empacotados e fechar a reprodutibilidade de build antes de qualquer ativação operacional ou do Marco C.
