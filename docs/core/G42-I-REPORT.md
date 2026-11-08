# G42 — Relatório de libertação modular do Dashboard

**Branch:** `integration/g42-dashboard-liberation`
**Base:** `217a9cbd70e449c8339006debc2a592a04796cf9` (`integration/g41-verifiable-distributions`)
**HEAD final desta entrega:** `436737d506a5dc6e80e8a142b0ef1d0f2054be23`
**Validação:** ambiente Windows, Python 3.12.14, dependências instaladas offline da wheelhouse autorizada.

## Resumo executivo

- **CONFIRMADO** — Criada uma worktree e branch G42 isoladas; as branches e worktrees históricas não foram alteradas.
- **CONFIRMADO** — G42.1 separa configuração do host (`host_config`) da configuração namespaced dos plugins.
- **CONFIRMADO** — G42.2 sanitiza falhas da store OAuth e mantém a lógica provider-neutral sem ativar Google/Authlib.
- **CONFIRMADO** — G42.3 permite compor uma página Dashboard com o Plugin Manager e serviços Core injetados, sem importar `auth.py`.
- **CONFIRMADO** — A composição sintética cobre os quatro plugins opcionais e os módulos administrativos legados selecionados; Filer substitui File Manager e Maily substitui Email/Settings para evitar rotas duplicadas.
- **CONFIRMADO** — Suite completa: 628 contabilizados, 611 aprovados, 17 ignorados, zero falhas e zero falhas esperadas.
- **NÃO VERIFICADO** — Validação Linux e equivalência com a publicação; os testes Linux Filer continuam ignorados.
- **INFERIDO** — A nova factory reduz a dependência do bootstrap monolítico para a composição de laboratório/desenvolvimento, mas ainda usa adapters e handlers legados.

## Alterações por fase

### G42.1 — Fronteira host/Core

`create_core_app` e `create_modular_dashboard_app` aceitam `host_config` separado do `CoreConfig` destinado aos plugins. A configuração de host é aplicada antes da composição Core. Teste sintético valida esta separação. Inventário: [G42-auth-responsibility-inventory.md](G42-auth-responsibility-inventory.md).

### G42.2 — Erros da store OAuth

Falhas da state store em `start` e `callback` são convertidas em `OAuthFlowError("state_store_unavailable")`, com auditoria sanitizada. Não são incluídos detalhes/segredos da exceção original na resposta. A store SQLite concorrente continua identificada como laboratório, sem alegação de durabilidade operacional entre processos.

### G42.3 — Composição do Dashboard

`create_modular_dashboard_app` mantém o carregamento de packages do checkout explicitamente opt-in (`allow_source_tree=False` por omissão). Pode criar um host modular e montar Core plugins mais adapters administrativos legados no mesmo Plugin Manager. A página administrativa usa identidade e autorização injetadas, inclui apenas ferramentas/endpoints montados e autorizados e serve o JavaScript de preferências apenas a uma identidade autenticada. A configuração de inicializadores legados fica desligada por omissão; pedir inicialização exige `FLAREBO_LAB=1`.

A seleção evita colisões observadas: Maily substitui os módulos legados Email e Settings; Filer substitui o File Manager legado. Os quatro packages Filer, Maily, SQL-Eler e Ticker foram exercitados apenas como composição sintética, sem ativação de serviços operacionais.

## Pareceres separados

| Dimensão | Parecer | Evidência/limite |
|---|---|---|
| Integração estrutural | **GO para desenvolvimento/laboratório** | Composição pela factory e Plugin Manager; testes sintéticos aprovados. |
| Segurança | **GO condicionado ao âmbito sintético** | Identidade/autorização Core injetadas; rotas da shell não autenticadas devolvem 401; não foram contactados serviços. Não é uma auditoria de publicação. |
| Preservação funcional | **Parcial / não demonstrada integralmente** | Composição monta blueprints legados; a nova landing page não reproduz todas as ações do Dashboard legado. |
| Independência modular | **Parcial** | Packages passam pelo Plugin Manager; os 12 módulos administrativos continuam adapters para handlers legados e partilham `clients.py` como autoridade. |
| Bootstrap modular | **Disponível para composição sintética** | Não substitui `auth.py`; não oferece login, callbacks OAuth Google ou logout operacional. Falha de registo requer descartar a aplicação nova, porque Flask não oferece rollback geral de blueprints. |
| Publicação operacional | **NO-GO / fora do âmbito** | Sem validação Linux, paridade publicada ou integração de autenticação operacional. Nenhuma publicação foi feita. |

## Limites e trabalho por resolver

- `auth.py` continua responsável pelo bootstrap Flask operacional, Authlib/Google, configuração de sessão e rotas de autenticação. Não foi alterado.
- A shell modular não fornece login, callbacks OAuth nem logout; uma identidade ausente recebe HTTP 401 com indicação de que o host tem de fornecer as rotas de autenticação.
- `clients.py` e os adapters legados continuam a fornecer autoridade de identidade, sessões, permissões e contexto de clientes; não há implementação independente desses domínios nesta missão.
- Pins e quick actions do Dashboard legado não são expostos na shell modular.
- `FLAREBO_LAB=1` é um guard para a opção de inicialização legada; não transforma serviços reais em sintéticos. A factory não foi usada para ligar serviços externos.
- A store SQLite OAuth é laboratorial; não foi demonstrada durabilidade multi-processo operacional.
- A suite deixou 17 testes ignorados: dez testes Linux Filer e sete testes Email legacy. Não contam como aprovados.
- Não foram acedidos CTs, serviços externos, bases de dados operacionais, credenciais ou dados reais; não houve push nem publicação.

## Testes e estado

`dev/test.ps1`: **628 contabilizados / 611 aprovados / 17 ignorados / 0 falhas / 0 falhas esperadas**. `pip check`, `git diff --check` e o teste dirigido da composição modular também passaram. Ambiente: venv própria da worktree G42, Python 3.12.14 e wheelhouse Windows CPython 3.12. A venv é ignorada pelo Git.

Os três commits de fase e os hashes SHA-256/IDs de blob dos onze ficheiros alterados desde a base estão em [G42-integration-manifest.json](G42-integration-manifest.json). O estado final deve ser confirmado após o commit documental.
