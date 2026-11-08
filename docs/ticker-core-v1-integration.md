# Integração do Ticker com Core Plugin Manager v1

## Contrato consultado

Contrato normativo lido em `docs/core/PLUGIN_CONTRACT_V1.md`, na worktree central `integration/bo-g4`, commit `a1f39921d7d43324233fe6872884ba39c4a98b95` (Core API 1.1.0). A worktree central foi consultada apenas em leitura.

## Manifesto e carregamento

`ticker_gateway/manifest.json` declara o plugin `ticker` versão `1.0.0`, entrypoint `ticker_gateway:create_plugin`, compatível com Core API `1.1.0` e sem dependências obrigatórias. Maily e Support são peers opcionais ligados por ports injetáveis. O composition root converte a lista JSON `dependencies` em tuplo para o `PluginManifest` e associa o entrypoint a um loader lazy. A factory devolve `TickerCoreV1Adapter`; a descoberta do manifesto não importa o pacote e só o loader chamado pelo Core ativa o plugin.

O Core decide confiança através de `trusted_plugins` e ativação através de `enabled_plugins`. Ticker não se adiciona à allowlist nem implementa registry. No snapshot consultado, `create_core_app` já encaminha ambas as opções para o manager.

## Lifecycle, configuração e superfície web

O adapter delega `register`, `initialize` e `shutdown` no `TickerPlugin`. `register` recebe a configuração já namespaced do `PluginContext`, valida apenas booleanos conhecidos, e staged-regista:

- blueprint namespaced `/admin/ticker/status` com permissão Core `ticker:manage`;
- navegação `ticker.email_gateway` com rótulos PT/EN.

A permissão `ticker:manage` é staged automaticamente pelo Core ao registar a blueprint e associada ao item de navegação.

O Core instala autorização central por pedido e valida CSRF nos métodos mutáveis. A rota é estritamente GET e não altera estado, portanto não necessita endpoint CSRF. Não há operação web POST/PUT/DELETE. Futuras escritas têm de usar proteção CSRF do host e autorização revalidada no serviço de domínio; não se deve criar sessão, autorização ou CSRF paralelos no Ticker.

`initialize` não abre transportes, inicia workers ou toca em serviços externos. `shutdown` é idempotente e apenas pára o runtime inerte. A configuração default mantém plugin, processamento, entrega e workers desligados; workers ainda não implementados são recusados mesmo que alguém tente ativá-los. A desativação suportada pelo Core v1 é excluir `ticker` da lista de plugins ativos e reiniciar o host; hot-disable após montagem de blueprint não é suportado.

## Independência e transações

O Ticker não importa `core.*`, Maily, Support Center, `auth.py` ou `support.py`. Os adapters `MailServicePort`, `InboundTransportPort`, `SupportCenterPort`, `CoreAuthorizationPort`, auditoria e armazenamento permanecem interfaces injetáveis. A ausência de Maily ou Support não impede carregar o plugin; operações que necessitam desses adapters ficam indisponíveis ou mantêm a mensagem em triagem.

As operações de domínio preservam os contratos de Unit of Work e idempotência já existentes. A API de plugin Core v1 não define por si só uma transação partilhada com Support; o composition root tem de injetar um adapter que partilhe a transação. Não se introduz broker/event bus para contornar esse requisito.

## Validação e limites

Os testes de conformidade verificam manifesto, factory/adaptador, registo staged, autorização aplicada pelo host de teste, método GET apenas, configuração estrita, ausência de peers e shutdown. A versão exata do Core consultada foi exercitada também pelo `PluginManager` real com fonte Ticker allowlisted e teste de arranque sem Ticker; este pacote mantém-se sem imports do Core para que possa ser atualizado independentemente.

Não são implementados nem ativados IMAP, SMTP, processamento automático ou workers. O adapter não torna o gateway operacional: faltam adapters reais de identidade de email, Support transacional, Maily e persistência.
