# G46-V — Evolução contínua do Dashboard

## Commits e dependências

- Base consolidada G45: `87be179dfcf3fb9c5d36c712ebe0eb8b2791eabe`. O delta G45 inclui o inventário, os handlers e a correção do import opcional Maily.
- Delta original G46-V: `c1b623fd7c6d0f5afed0029d2f78b2328f21e0b5`; portado sem conflitos para a base consolidada como `9d92532` e validado nesta worktree.
- Branch/worktree desta frente: `feature/g46-dashboard-parity` / `integration-bo-g46-vega`, criada limpa sobre a base indicada.

## Diferenças exclusivas da G46-V

- `_nav.html`: Overview, Visit website, Switch account, Access through e Sign out passam a usar pares PT/EN no mecanismo visual `.command-pt` / `.command-en` existente.
- `_tool_hub.html` e fallback de `dashboard_modular.html`: estados passam a descrever a interface sem sugerir saúde do fornecedor: “Interface disponível”, “Interface de inventário”, “Integração parcial”, com equivalentes ingleses. Catálogo vazio usa texto neutro “Não há ferramentas disponíveis neste contexto”, sem deduzir falta de permissão ou instalação.
- `dashboard_unavailable.html`: título passa a ser neutro; o conteúdo PT/EN existente descreve a indisponibilidade sem mostrar detalhes internos.
- `tests/test_g46_localization_http.py`: testes HTTP do runner modular verificam PT/EN, preferência e fallback por idioma do browser, Superadmin/cliente/delegado, escopo de navegação, estado 503 e escaping de texto dinâmico.
- Não foi necessária alteração de `tool_catalog.py`: nomes, categorias e descrições já transportam variantes PT/EN. Também não foi alterada a store ou o mecanismo de preferência existente.
- A revisão detetou que itens de menu de plugins ficavam fora do catálogo comum. A shell agora acrescenta rotas de plugin autorizadas à mesma lista usada no menu, pesquisa, cartões e pins; mantém a autorização Core e remove do catálogo rotas de menu cuja decisão central nega acesso.

## Localização

O mecanismo existente em `static/preferences.js` mantém a preferência `47flare_lang`; quando não existe valor válido, escolhe EN para `navigator.language` iniciado por `en`, PT para os restantes casos. A troca actualiza `document.documentElement.lang`, que controla os spans PT/EN.

Strings cobertas: Overview, Visit website, Switch account, Access through, Sign out, títulos e apresentação de Superadmin/conta, estados dos cards, pesquisa/catálogo (já bilingues) e página de interface indisponível. Valores dinâmicos como o nome da conta continuam a ser escapados pelo Jinja.

## Estados e segurança

- **Interface disponível** significa que a interface/rota existe; não confirma ligação ou estado operacional do serviço.
- **Interface de inventário** identifica uma página de inventário sem afirmar que há dados recentes.
- **Integração parcial** continua distinta das anteriores.
- **Indisponível/dependência em falta** continua a ser expressa na resposta específica HTTP 503 G45; a página é bilingue e não executa operações.
- **Rota ausente** continua 404 e não é publicada no catálogo.
- **Sem permissão** continua a ser filtrado pelo catálogo/guards centrais e não é apresentado como “plugin não instalado”. A shell não revela estados administrativos a clientes/delegados.
- **Plugin desactivado** não é verificável no runner actual: não há plugin opcional descoberto e desactivado. Não foi simulada uma distinção que o backend não fornece.

Menu, pesquisa, pins e acções rápidas consomem a lista unificada `dashboard_tools`. Os itens administrativos de plugin são acrescentados apenas depois da decisão Core existente; a ausência de rota GET ou uma decisão negada mantém o item fora de todas estas superfícies. Não foram alterados os handlers de negócio, autenticação, sessão, loader ou operações reais.

## Testes

Execução em laboratório com `FLAREBO_LAB=1`, `FLAREBO_BOOTSTRAP=modular`, dados sintéticos e `%TEMP%`/`%TMP%` dentro de `devdata`.

- Novos testes G46: **6**, via `dev/run_local.py`; incluem uma rota/plugin sintético para coerência entre navegação, pesquisa, cartões e pins, com visibilidade negada ao cliente.
- Suite combinada G46 + G45 + G44 + catálogo + pins + composição Core: **50 testes passaram**.
- Casos novos cobrem conteúdo PT/EN, fallback válido/inválido do idioma guardado pela expressão do cliente, Superadmin/cliente/delegado, 503 bilingue, escaping de nome dinâmico e ausência de links administrativos para cliente.
- Sem chamadas a serviços externos ou dados reais.

## Matriz curta de paridade e bloqueios

| Área | Estado G46 | Nota |
|---|---|---|
| Shell/navigation | IMPLEMENTADA | PT/EN nos rótulos; menu, pesquisa, catálogo e pins usam a lista unificada de rotas autorizadas. |
| Pesquisa/catálogo | IMPLEMENTADOS | Nomes, categorias e descrições bilingues; resultados permanecem limitados ao contexto autorizado. |
| Pins/acções rápidas | IMPLEMENTADOS | Labels existentes são bilingues; CSRF e handlers mantidos. |
| Estados dos cards | PARCIAIS | Interface, inventário e integração parcial distintos; disponibilidade em runtime é confirmada na página/HTTP, não inferida da factory. |
| Dependência indisponível | IMPLEMENTADA | Página 503 G45 bilingue; sem detalhe SQL ou acção operacional. |
| Disabled vs. não instalado | NÃO VERIFICADO | Falta um estado de ciclo de vida correspondente no entrypoint modular seleccionado. |
| Monitorização | AUSENTE no modular actual | A rota legacy não está montada; continua oculta/404, fora do âmbito permitido `auth.py`. |
| Páginas administrativas | PARCIAIS | Handlers legacy montados são reutilizados; algumas dependências laboratoriais respondem 503 explícito. |

## Integração futura

Inter pode integrar o delta G46 sobre a base consolidada `87be179`; o histórico G45 permanece intacto. Preservar os pares PT/EN e o vocabulário “interface disponível” para não dar a entender que o fornecedor foi verificado. Para distinguir plugin desactivado de não instalado será necessário um estado de ciclo de vida fornecido pelo host/loader e testável pelo entrypoint modular; não inferir essa diferença a partir da ausência de rota.
