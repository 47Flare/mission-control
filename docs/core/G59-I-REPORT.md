# G59 — Marco A: Hosting independente

## Estado

- Branch: `integration/g59-hosting-plugin`
- Base G58: `d7b9e0de3bcb9bfd8c9ad1e436d59c11512ef816`
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g59-inter`
- Âmbito: desenvolvimento local e laboratório sintético; sem push, publicação, CTs ou serviços reais.

## Resultado funcional

O catálogo Core reconhece `hosting` como plugin opcional permitido, com descoberta lazy. O Core continua a arrancar quando Hosting está ausente ou desativado; o Plugin Manager não importa o package nem regista as suas rotas nesses estados. Os quatro plugins especializados continuam a poder ser compostos sem Hosting.

O package `hosting_plugin` implementa listagem e detalhe para clientes através do contrato Core API 1.1.0. Regista apenas rotas GET com `hosting:view`, exige identidade autenticada de cliente e usa uma capability `HostingReadPort` injetada pelo host. Os handlers projetam uma allowlist de campos e não expõem caminhos de filesystem, proprietário ou nomes de bases de dados.

Foi acrescentada uma prova HTTP sintética numa única aplicação Core-only: login/callback artificial, seleção de conta com CSRF, landing, listagem, detalhe, recusa de recurso pertencente a outra conta, revogação de membership entre pedidos e filtragem de campos privados. A alteração Core em `core/dashboard.py` faz chegar à composição Core-only a mesma capability `account_selection` usada pela jornada G58. A aplicação não monta simultaneamente os handlers Hosting legacy e o package substituto, evitando colisão das rotas partilhadas.

## Integração

Entregas seletivamente incorporadas:

- Forge `3bd2dd096898cf06db940d02a46eb4667fb7e292`: fonte Hosting opcional e testes do catálogo.
- Nexus `fb37b1940bd79bfc47d37163967e4297ba6a344b`: package Hosting, manifesto, templates e testes.
- Inter `e0367ab8cf3b551138905da317c2bbb5c9c97573`: ligação da seleção de conta na composição Core-only e jornada HTTP sintética.

As alterações locais finais ajustam fixtures e expectativas antigas para a quinta fonte Hosting. O manifesto `G59-integration-manifest.json` regista os blobs, SHA-256, origens, validação e limites conhecidos.

## Validação

Runner G9.3, com rede, subprocessos e SQLite fora da raiz temporária bloqueados:

- Suite completa: **908 executados; 891 aprovados; 17 ignorados; 0 falhas/erros**.
- Testes dirigidos: catálogo Core 14/14; catálogo de fontes 9/9; instalado-desativado 2/2; composição modular 18/18.
- `git diff --check`: a confirmar após finalizar este relatório e o manifesto.

Os 17 ignorados permanecem pendentes e não contam como aprovados. Não houve contacto com serviços externos nem utilização de dados reais.

## Independência demonstrada e limites

**Demonstrado em laboratório:** package isolado dos módulos legacy proibidos; descoberta opcional; estados ausente/desativado sem import e sem rotas; ativação em composição Core-only; listagem/detalhe sintéticos; CSRF na seleção de conta; isolamento sintético e revogação entre pedidos.

**Não demonstrado:** instalação e descoberta a partir de wheel isolada; estado persistente e operações administrativas de ciclo de vida; atualização/rollback independente; execução sem o checkout no `sys.path` para a prova ponta a ponta; revogação concorrente durante uma leitura do provider.

O isolamento por alojamento depende da implementação confiável de `HostingReadPort`: tem de filtrar pelo contexto de conta autenticado e revalidá-lo em cada chamada, inclusive depois da leitura antes de devolver o resultado. A autorização Core de `hosting:view` não substitui esse contrato por recurso. O parecer Aegis é, por isso, **GO condicionado para a composição sintética e NO-GO para ligar qualquer adaptador operacional** até essa propriedade ser demonstrada. A revisão Prism também assinala que a jornada ponta a ponta usa source tree, não uma wheel instalada.

Este marco não conclui o SDK de terceiros, o ciclo administrativo do Plugin Manager nem a migração de outros módulos legacy. Não declara paridade operacional ou independência completa da plataforma.

## Parecer do Marco A

**GO condicionado para desenvolvimento sintético e revisão independente.** A jornada de cliente G58 foi preservada e executada com Hosting como package opcional via Core. Antes de congelar o marco, atualizar os campos finais de commit no manifesto, executar `git diff --check`, confirmar worktree limpa após commit e solicitar auditoria Seth sobre o SHA congelado.
