# 47Flare G44-FINAL — Relatório de consolidação

## Identidade e proveniência

- Branch: `integration/g44-loader`.
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g44-inter`.
- Base G43: `d17633d964aefbadf0c75bff5ea1c653a69689c3`.
- Candidata anterior: `134b7a03ec3a776e91ff61b056a6192a18d26b31`.
- Commits incluídos: Inter G44-A `a06fa3f816569fe05b678bd573f376d3358a4b26`; Forge F `0b1ad93229f64e76a05e6c3ea66163ba2d0d22a8`; Forge F2 `bad93f8bbe06dab460168d698810e639baa5ec42`; Vega V `0a929424ab37c4dec1189755105ca0153f4e31e0`; Vega V2 `8133f8f0ac8f5d49daba2a627da0b8b814606853`.
- Commit de integração do delta F2/V2: `fdffcbb9c35f625cdefbff04cdfe4566ef5b95d6`. O relatório e manifesto finais seguem num commit documental posterior; o HEAD de entrega consta da resposta final e pode ser confirmado com `git rev-parse HEAD`.
- Proveniência por caminho, blob e SHA-256: `G44-integration-manifest.json`.

Foram usadas apenas as versões commitadas identificadas acima. Alterações locais não commitadas observadas nas worktrees de origem foram excluídas e não inspecionadas. As worktrees Forge e Vega não foram alteradas.

## Arquitetura antes e depois

**Antes:** o loader confirmava o entry point/fonte, mas o importador padrão podia executar `.pyc` timestamp-based diferente da fonte verificada. O lifecycle tinha transições repetidas no adapter legacy e no lifecycle sintético; o bootstrap compunha os handlers legacy. A navegação modular e a legacy tinham markup de menu separado.

**Depois:** o loader valida os bytes da fonte registada e compila esses mesmos bytes para o entry point, submódulos e imports tardios; caches `.pyc` não são executados. `HostSessionLifecycle` centraliza establish com rollback, renew com revalidação, rotação CSRF e invalidate. Writers legacy e sintético mantêm os formatos e autoridades existentes. A shell comum usa o catálogo de ferramentas autorizado e montado, ligado aos handlers existentes.

## Segurança de identidade e sessão

- O lifecycle legacy consulta a identidade ativa existente via `clients.py`; não introduz store de identidade. Membership, delegações, seleção de conta e revogação continuam sob a autoridade Core/`clients.py`.
- Falha no writer ou na rotação CSRF restaura o estado da sessão. Renovação é precedida de revalidação de identidade; erro durante a rotação repõe a sessão anterior.
- A rota legacy de callback mantém o fluxo Authlib, allowlist do administrador e binding de cliente existentes. O lifecycle Core é usado na escrita/invalidade após autenticação. O fluxo Core modular não é ligado ao Google real.
- `AuthlibGoogleProvider` exige resposta Authlib com ID token e claims de issuer, subject, nonce e email verificado coerentes antes de emitir `VerifiedOAuthIdentity`. `CoreOAuthFlow` rejeita mappings genéricos; não aceita claims arbitrárias como identidade.
- Logout preserva a rota POST e CSRF. Troca de conta, delegação e revogação continuam nos handlers e verificações backend existentes.

## Vega V2 e paridade

O menu comum consome `dashboard_tools`, a mesma lista autorizada e montada que alimenta a pesquisa local. Pins e preferências permanecem associados ao utilizador/contexto; a shell apresenta conta ativa e indicador de delegação e aponta para o handler existente de seleção. Quick action de Tickets exige a permissão `manage`. Uma rota ausente não é anunciada e responde 404; método indisponível responde 405.

| Área | Estado após G44-FINAL | Limite |
|---|---|---|
| Pesquisa, menu e navegação | Implementados pela lista comum de destinos autorizados/montados | Não pesquisa registos de clientes/alojamentos; filtragem é local no browser. |
| Pins e preferências | Implementados e testados por conta/contexto | Dependem das stores/handlers existentes. |
| Conta ativa e acesso delegado | Exibidos e ligados ao selector existente | Autorização e seleção continuam em `clients.py`. |
| Support/Tickets | Leitura e criação por permissão separada; revogação aplicada | Handlers continuam em `support.py`. |
| Plugins ausentes | Fail-closed, sem link/rota | Estado “descoberto mas desativado” não foi demonstrado pelo runner desta candidata. |
| Páginas administrativas/clientes legacy | Continuam disponíveis através dos módulos existentes | Comparação exaustiva de todas as páginas, rotas, métodos e permissões não executada. |

Não se declara paridade integral nem independência completa dos módulos.

## Testes e evidência

- Suite `dev/test.ps1`: **652 executados, 635 aprovados, 17 ignorados, zero falhas/erros**.
- Testes dirigidos loader, Core/OAuth, bootstrap modular/legacy e HTTP dashboard: **67 aprovados**.
- Testes adversariais do loader: `.pyc` timestamp/tamanho correspondente adulterado, `.pyc` obsoleto/criado depois da resolução, imports tardios, submódulos, RECORD, shadowing, entry points, localização, colisões, ausência e distribuição inválida.
- Cinco wheels instalados em venv descartável: Activity 1.0.2, Filer 1.0.1, Maily 1.2.0, SQL-Eler 1.0.0 e Ticker 1.0.1. Dois processos novos com bytecode ativo descobriram as cinco distribuições, carregaram factories e recursos; `pip check` passou e foram observados 69 `.pyc` gerados.
- Login/logout, sessões, renew, CSRF, callbacks sintéticos, troca de conta, delegações, revogações, catálogo/pesquisa, pins, menu, plugins juntos/ausentes e bootstrap legacy/modular estão cobertos pelas suites sintéticas.
- `git diff --check`: sem erros.
- Os 17 ignorados permanecem explícitos: 10 testes Filer que requerem Linux e 7 testes Email legados. Não contam como aprovados.

Nenhum teste usou credenciais reais, Google, CTs, Stalwart, MariaDB ou dados de clientes.

## Limites operacionais e modelo de ameaça

Esta é uma candidata de desenvolvimento validada em ambiente sintético. Não foi publicada e não se declara operacional. OAuth Google operacional permanece no callback legacy; não foi exercitado contra o fornecedor. Escritas Stalwart, diagnóstico real, transporte/workers Ticker, provider SQL operacional e acesso/escrita Filer não foram ativados. Os testes de laboratório não provam comportamento de serviços reais.

O loader vincula execução à fonte e ao RECORD local, mas não autentica o publicador: um atacante que substitua código e metadados instalados em conjunto, comprometa o processo anfitrião ou contorne o fluxo de imports permanece fora do modelo validado. Os testes Linux Filer continuam pendentes.

## Parecer

Integração estrutural: **concluída para os commits nomeados**. Integridade local do loader: **validada nos casos adversariais executados**. Sessões partilhadas, preservação funcional e paridade alvo: **validadas sinteticamente, com as limitações acima**. Publicação operacional e paridade total: **não aprovadas/não demonstradas**.
