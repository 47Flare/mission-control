# Plugin Manager — reconciliação do estado aplicado

## Modelo de estado

O Core mantém separadamente:

- **Desired**: preferência persistida do administrador.
- **Current**: estado do plugin no `PluginManager` da aplicação em execução.
- **Applied**: estado confirmado da composição que carregou o plugin.
- **Pending**: transição conhecida entre enabled/disabled que aguarda uma composição nova.

Uma composição só é registada depois de discovery, activation, montagem das rotas e restantes passos da composição concluírem. O Core não ativa um plugin a partir do registo `Applied`, nem infere sucesso a partir do estado pretendido.

## Diagnóstico DEV, 2026-11-14

Serviço observado: `47flare-core-standalone.service`, release `atlas-ticker-host-allowlist-31b5a44`, processo `flarecore`, Gunicorn com um worker. A unidade carrega a instância `/opt/47flare-core-standalone/instance`; `plugin-state.sqlite` é obtida de `standalone.json` e coincide com a base consultada. O health e a rota HTTPS foram respondidos pelo standalone.

Durante a inspeção, o separador do Plugin Manager já estava aberto desde antes do restart. A primeira leitura do DOM mostrava dados antigos; depois de recarregar, os valores passaram a coincidir com a SQLite operacional. Domain Watcher 0.1.1 estava instalado e compatível, com Desired/Applied desativados e botão Enable disponível. Não havia registo de ativação pendente para ele. O Ticker tinha Desired ativo e Applied desativado; esse estado é uma transição pendente própria e não foi alterado nesta missão.

Foi também encontrado um defeito transversal que podia produzir `Applied=Unknown`: a composição gera um ID process-local, mas a SQLite guarda apenas uma linha aplicada por plugin. Se outro worker/processo escrever a sua composição, o worker anterior deixa de reconhecer a sua composição válida e a UI informa `Unknown`. A unidade DEV observada tem um único worker, portanto este defeito latente não explica o estado atualmente observado nessa unidade. Um browser que permanece aberto também conserva o snapshot HTML/JSON anterior até recarregar.

## Correção

Após a composição e o compare-and-set inicial terem sido confirmados, cada aplicação mantém o snapshot exato da sua composição carregada. Se o registo SQLite tiver sido substituído por outro ID, o Plugin Manager volta a registá-lo apenas quando:

1. A aplicação ainda tem a mesma instância de store e o mesmo snapshot completo.
2. Os estados atuais do `PluginManager` continuam a corresponder aos estados capturados após activation.
3. O compare-and-set do store confirma que a revisão Desired não mudou desde a composição.

Isto é idempotente e não ativa nem marca como aplicado qualquer plugin apenas por intenção. Um snapshot antigo não é reconciliado. Estados `unknown`, `error`, `incompatible`, `missing` e `dependency_missing` não são apresentados como transições Pending. As verificações que impedem Enable para plugins indisponíveis/incompatíveis permanecem.

## Recuperação e operação

- Após reiniciar o standalone, uma nova composição regista o seu próprio snapshot completo.
- Se uma operação de estado mudou enquanto a composição estava a arrancar, o CAS falha; o estado fica por reconciliar até uma nova composição.
- Se a UI já estava aberta antes do restart, recarregar `/dashboard/admin/plugins` para obter o snapshot HTTP atual.
- Um erro de inicialização continua visível em `Current/Diagnostic`; não é convertido numa ativação.

## Testes

`tests/test_core_plugin_state_reconciliation.py` cobre substituição do ID entre composições válidas, linha aplicada ausente, snapshot obsoleto e distinção Pending/error. As suites existentes de store, composição, HTTP/CSRF e standalone devem permanecer aprovadas.
